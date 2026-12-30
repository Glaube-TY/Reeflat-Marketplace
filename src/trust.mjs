import assert from 'node:assert/strict';
import {receive} from './transfer.mjs';
import {generateKeyPairSync,createPrivateKey,createPublicKey,sign,verify} from 'node:crypto';
import {fields,identity,digest,id,version,timestamp,sha} from './registry.mjs';

export const keysPath='keys.json',headPath='head.json';
export const objectPath=hash=>'objects/'+hash+'.zip';
export const snapshotPath=hash=>'snapshots/'+hash+'.json';
const positive=n=>Number.isSafeInteger(n) && n>0;
const keyName=s=>typeof s==='string' && /^[a-z0-9][a-z0-9._-]{0,127}$/.test(s);
const day=86400000;

export function canonical(value) {
  if(typeof value==='string')assert(value.isWellFormed());
  if(typeof value==='number')assert(Number.isSafeInteger(value));
  if(value===null || ['boolean','string','number'].includes(typeof value))return JSON.stringify(value);
  if(Array.isArray(value))return '['+value.map(canonical).join(',')+']';
  assert(Object.getPrototypeOf(value)===Object.prototype,'Expected JSON object');
  return '{'+Object.keys(value).sort().map(key=>canonical(key)+':'+canonical(value[key])).join(',')+'}';
}
export const encode=value=>Buffer.from(canonical(value));
export function decode(bytes) {
  const value=JSON.parse(bytes);
  assert(encode(value).equals(bytes),'Noncanonical document');
  return value;
}
function unpack(text,size) {
  assert(typeof text==='string');
  const bytes=Buffer.from(text,'base64');
  assert(bytes.length===size && text===bytes.toString('base64'),'Invalid encoding');
  return bytes;
}
function publicKey(text) {
  return createPublicKey({key:{kty:'OKP',crv:'Ed25519',x:unpack(text,32).toString('base64url')},format:'jwk'});
}
export function keyPair() {
  const {privateKey,publicKey}=generateKeyPairSync('ed25519');
  return {privateKey:privateKey.export({type:'pkcs8',format:'pem'}),publicKey:Buffer.from(publicKey.export({format:'jwk'}).x,'base64url').toString('base64')};
}
function message(domain,payload) {
  assert(['root','release','head'].includes(domain));
  return Buffer.from('reeflat-market-'+domain+'\n'+canonical(payload));
}
export function signed(domain,payload,pem) {
  assert(!Object.hasOwn(payload,'signature'));
  const key=createPrivateKey(pem);
  assert(key.asymmetricKeyType==='ed25519');
  return {...payload,signature:sign(null,message(domain,payload),key).toString('base64')};
}
function authentic(domain,document,key) {
  const {signature,...payload}=document;
  assert(verify(null,message(domain,payload),publicKey(key),unpack(signature,64)),'Invalid '+domain+' signature');
}

export function checkKeys(keys,root,minimum=0) {
  fields(keys,'format generation keys revokedKeyIds signature');
  assert(keys.format===1 && positive(keys.generation) && keys.generation>=minimum,'Key rollback');
  authentic('root',keys,root);
  assert(Array.isArray(keys.keys) && keys.keys.length>0 && keys.keys.length<=64);
  assert(Array.isArray(keys.revokedKeyIds) && keys.revokedKeyIds.every(keyName));
  const names=new Set(),material=new Set([root]);
  for(const key of keys.keys){
    fields(key,'keyId purpose publicKey notBefore notAfter');
    assert(keyName(key.keyId) && !names.has(key.keyId) && !material.has(key.publicKey),'Duplicate or root key');
    assert(key.purpose==='market-index-release' && timestamp(key.notBefore) && timestamp(key.notAfter) && key.notBefore<key.notAfter);
    publicKey(key.publicKey);
    names.add(key.keyId);
    material.add(key.publicKey);
  }
}
function delegate(keys,keyId,issued,now) {
  const entry=keys.keys.find(key=>key.keyId===keyId);
  assert(entry && !keys.revokedKeyIds.includes(keyId),'Revoked or missing key');
  assert(entry.notBefore<=issued && issued<entry.notAfter && now<entry.notAfter,'Delegate expired or not valid yet');
  return entry;
}

export function releaseProof(row,keyId,pem) {
  const {key,ownerId,repoId,release}=row;
  return signed('release',{format:1,key,version:release.version,sha256:release.sha256,ownerId,repoId,keyId},pem);
}
export function signHead(keys,snapshot,now,keyId,pem) {
  const entry=delegate(keys,keyId,now,now);
  const hash=sha(encode(snapshot));
  const expiresAt=new Date(Math.min(Date.parse(now)+7*day,Date.parse(entry.notAfter))).toISOString();
  return signed('head',{format:1,sequence:snapshot.sequence,keysGeneration:keys.generation,keysPath,keysSha256:sha(encode(keys)),
    snapshotPath:snapshotPath(hash),snapshotSha256:hash,publishedAt:now,expiresAt,keyId},pem);
}
export function checkHead(root,keys,head,now,floor={}) {
  fields(head,'format sequence keysGeneration keysPath keysSha256 snapshotPath snapshotSha256 publishedAt expiresAt keyId signature');
  checkKeys(keys,root,floor.generation);
  if(keys.generation===floor.generation && floor.keysSha256)assert.equal(head.keysSha256,floor.keysSha256,'Key fork');
  assert(head.format===1 && positive(head.sequence) && head.sequence>=(floor.sequence??1),'Sequence rollback');
  if(head.sequence===floor.sequence && floor.headSha256) assert.equal(sha(encode(head)),floor.headSha256,'Head fork');
  assert(head.keysGeneration===keys.generation && head.keysPath===keysPath && head.keysSha256===sha(encode(keys)),'Keys mismatch');
  assert(digest(head.snapshotSha256) && head.snapshotPath===snapshotPath(head.snapshotSha256));
  assert(timestamp(now) && timestamp(head.publishedAt) && timestamp(head.expiresAt));
  assert(head.publishedAt<=now && now<head.expiresAt && Date.parse(head.expiresAt)-Date.parse(head.publishedAt)<=7*day,'Head expired or not valid yet');
  const signer=delegate(keys,head.keyId,head.publishedAt,now);
  assert(head.expiresAt<=signer.notAfter);
  authentic('head',head,signer.publicKey);
}

export function checkSnapshot(keys,head,bytes,now) {
  assert.equal(sha(bytes),head.snapshotSha256,'Snapshot digest mismatch');
  const snapshot=decode(bytes);
  fields(snapshot,'format sequence entries revocations');
  assert(snapshot.format===1 && snapshot.sequence===head.sequence && Array.isArray(snapshot.entries) && Array.isArray(snapshot.revocations));
  const names=new Set(),repos=new Set(),blocked=new Set(),revoked=new Set();
  for(const rev of snapshot.revocations) {
    fields(rev,'key revokedAt reason','revokedDigests');
    assert(timestamp(rev.revokedAt) && typeof rev.reason==='string' && !revoked.has(rev.key));
    revoked.add(rev.key);
    for(const hash of rev.revokedDigests??[]){assert(digest(hash));blocked.add(hash);}
  }
  for(const row of snapshot.entries){
    fields(row,'key kind ownerId repoId repository health','release proof metadata display');
    identity(row);
    assert(!names.has(row.key) && !repos.has(row.repoId),'Duplicate snapshot identity');
    names.add(row.key);
    repos.add(row.repoId);
    assert(['healthy','stale','unavailable','quarantined','revoked'].includes(row.health));
    assert.equal(revoked.has(row.key),row.health==='revoked');
    if(!row.release){
      assert(row.health!=='healthy' && !row.proof && !row.display && !row.metadata);
      continue;
    }
    const p=row.proof;
    fields(row.release,'version releaseId assetId sha256');
    assert(id(row.release.releaseId) && id(row.release.assetId));
    fields(p,'format key version sha256 ownerId repoId keyId signature');
    assert(!revoked.has(row.key) && !blocked.has(p.sha256),'Revoked release');
    assert(p.format===1 && p.key===row.key && p.ownerId===row.ownerId && p.repoId===row.repoId);
    assert(version(p.version) && p.version===row.release.version && digest(p.sha256) && row.release.sha256===p.sha256);
    authentic('release',p,delegate(keys,p.keyId,head.publishedAt,now).publicKey);
    fields(row.metadata,'name author description url minAppVersion requiredFeatures appIcon readme','preview');
    for(const file of [row.metadata.appIcon,...Object.values(row.metadata.readme),row.metadata.preview].filter(Boolean))
      assert(Object.hasOwn(row.display,file),'Missing display asset');
    for(const [name,file] of Object.entries(row.display)){
      fields(file,'path size sha256','width height');
      const suffix=/\.(png|webp|jpe?g|md)$/.exec(name)?.[0];
      assert(suffix && digest(file.sha256) && positive(file.size) && file.size<=786432);
      assert.equal(file.path,'assets/'+file.sha256+suffix);
    }
  }
  for(const key of revoked)assert(names.has(key));
  return snapshot;
}

export async function verifyChain(root,get,now,floor={}) {
  const head=decode(await get(headPath));
  const keys=decode(await get(keysPath));
  checkHead(root,keys,head,now,floor);
  const snapshot=checkSnapshot(keys,head,await get(head.snapshotPath),now);
  const verified=new Set([headPath,keysPath,head.snapshotPath]);
  for(const row of snapshot.entries){
    if(!row.release)continue;
    const path=objectPath(row.release.sha256);
    const file=await receive(await get(path));
    assert.equal(file.sha256,row.release.sha256,'Object digest mismatch');
    verified.add(path);
    for(const item of Object.values(row.display)){
      const bytes=await get(item.path);
      assert.equal(sha(bytes),item.sha256,'Object digest mismatch');
      if(item.size)assert.equal(bytes.length,item.size);
      verified.add(item.path);
    }
  }
  return {head,keys,snapshot,verified,floor:{sequence:head.sequence,generation:keys.generation,keysSha256:head.keysSha256,headSha256:sha(encode(head))}};
}
