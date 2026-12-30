import assert from 'node:assert/strict';
import {sha,registry,digest} from './registry.mjs';
import {displayFiles} from './verifier.mjs';
import {poll} from './github.mjs';
import {withPackages,receive} from './transfer.mjs';
import {keysPath,headPath,objectPath,encode,decode,checkKeys,checkHead,checkSnapshot,verifyChain,releaseProof,signHead} from './trust.mjs';
import {managed} from './store.mjs';

const backupKeys=hash=>'keysets/'+hash+'.json';

async function read(storage,path) {
  const result=await storage.get(path);
  assert(result,'Missing '+path);
  return result.stream??result.bytes;
}
async function immutable(storage,path,bytes) {
  if(!await storage.head(path))await storage.put(path,bytes);
  const copy=await read(storage,path);
  if(path.startsWith('objects/')){
    const checked=await receive(copy);
    assert(checked.size===bytes.size && checked.sha256===bytes.sha256,'Readback failed');
  }else assert.equal(sha(copy),sha(bytes),'Readback failed');
}
async function current(storage,etag) {
  const actual=(await storage.head(headPath))?.etag ?? null;
  if(actual!==etag)throw Object.assign(Error('Concurrent publication'),{status:412});
}
async function prune(storage,live,etag,dry) {
  const candidates=(await storage.list()).filter(path=>managed.test(path) && !live.has(path));
  const removed=[];
  for(const path of candidates){
    if(dry)continue;
    const prior=await storage.head(path);
    if(!prior)continue;
    await current(storage,etag);
    assert(!live.has(path));
    await storage.remove(path,prior.etag);
    removed.push(path);
  }
  return {candidates,removed};
}

export async function publish({storage,api,rows,root,keys,keyId,pem,now,dry=false,bootstrap=false}) {
  checkKeys(keys,root);
  const bindings=registry(rows);
  const old=await storage.get(headPath);
  const previous=old && decode(old.bytes);
  const priorKeys=await storage.get(keysPath);
  const etag=old?.etag??null;
  let entries=[];
  if(previous){
    assert(priorKeys && digest(previous.keysSha256));
    assert(previous.publishedAt<=now,'Clock regression');
    const original=sha(priorKeys.bytes)===previous.keysSha256?priorKeys.bytes:await read(storage,backupKeys(previous.keysSha256));
    const prior=decode(original);
    checkHead(root,prior,previous,previous.publishedAt);
    entries=checkSnapshot(prior,previous,await read(storage,previous.snapshotPath),previous.publishedAt).entries;
    for(const entry of entries) {
      const binding=bindings.get(entry.key);
      assert(binding && binding.repoId===entry.repoId && binding.kind===entry.kind,'Binding removed or changed');
      if(entry.health==='revoked')assert(binding.status==='revoked','Revocation is permanent');
    }
  }else assert(bootstrap,'Explicit initialization required');
  if(priorKeys){
    const currentKeys=decode(priorKeys.bytes);
    checkKeys(currentKeys,root,previous?.keysGeneration);
    assert(keys.generation>currentKeys.generation || encode(keys).equals(priorKeys.bytes),'Key generation conflict');
    assert(currentKeys.revokedKeyIds.every(key=>keys.revokedKeyIds.includes(key)),'Revocation removed');
    for(const item of keys.keys){
      const before=currentKeys.keys.find(k=>k.keyId===item.keyId);
      assert(!before || before.publicKey===item.publicKey,'Key ID reuse');
    }
  }
  const byKey=new Map(entries.map(row=>[row.key,row]));
  const snapshot={format:1,sequence:(previous?.sequence??0)+1,entries:[],revocations:[]};
  const diagnostics=[];
  const staged=new Set();
  async function stage(path,bytes) {
    if(staged.has(path))return;
    await immutable(storage,path,bytes);
    staged.add(path);
  }
  for(const key of [...bindings.keys()].sort()){
    const row=bindings.get(key), prior=byKey.get(key);
    const entry={key,kind:row.kind,repoId:row.repoId,ownerId:row.ownerId,repository:row.repository};
    snapshot.entries.push(entry);
    if(row.status==='revoked'){
      entry.health='revoked';
      snapshot.revocations.push({key,...row.revocation});
      continue;
    }
    await withPackages(async (path,previousPath)=>{
      let baseline;
      if(prior?.release){
        const stream=await read(storage,objectPath(prior.release.sha256));
        baseline=await receive(stream,previousPath);
        assert.equal(baseline.sha256,prior.release.sha256,'Bad previous package');
      }
      const transfer=prior && prior.ownerId!==row.ownerId;
      const update=await poll(api,row,prior,baseline,path);
      entry.health=update.health;
      entry.repository=update.repository??prior?.repository??row.repository;
      if(update.reason)diagnostics.push({key,health:update.health,reason:update.reason});
      if(transfer)assert(update.release && update.release.sha256===row.release.sha256,'Transfer requires a reviewed upgrade');
      if(update.release){
        const {report,file,release}=update;
        const {assets,display}=await displayFiles(path,report);
        entry.release=release;
        entry.display=display;
        const names=['name','author','description','url','minAppVersion','requiredFeatures','appIcon','readme','preview'];
        entry.metadata=Object.fromEntries(names.filter(name=>Object.hasOwn(report,name)).map(name=>[name,report[name]]));
        await stage(objectPath(release.sha256),file);
        for(const [path,content] of assets)await stage(path,content);
      }else if(baseline) {
        entry.release=prior.release;
        entry.display=prior.display;
        entry.metadata=prior.metadata;
      }
    });
    if(entry.release)entry.proof=releaseProof(entry,keyId,pem);
  }
  const head=signHead(keys,snapshot,now,keyId,pem);
  checkHead(root,keys,head,now);
  const body=encode(snapshot);
  assert(body.length<=16*1024*1024,'Snapshot too large');
  checkSnapshot(keys,head,body,now);
  await current(storage,etag);
  await immutable(storage,head.snapshotPath,body);
  if(!priorKeys || !priorKeys.bytes.equals(encode(keys))){
    if(priorKeys)await immutable(storage,backupKeys(sha(priorKeys.bytes)),priorKeys.bytes);
    await storage.put(keysPath,encode(keys),priorKeys?.etag);
  }
  const readStaged=path=>path===headPath?encode(head):read(storage,path);
  await verifyChain(root,readStaged,now);
  const written=await storage.put(headPath,encode(head),etag);
  const live=await verifyChain(root,path=>read(storage,path),now,{sequence:head.sequence,headSha256:sha(encode(head))});
  await current(storage,written.etag);
  const cleanup=await prune(storage,live.verified,written.etag,dry);
  return {head,snapshot,diagnostics,cleanup};
}
