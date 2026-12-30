import test from 'node:test';
import assert from 'node:assert/strict';
import {writeFileSync,createReadStream} from 'node:fs';
import {Readable} from 'node:stream';
import {join} from 'node:path';
import {packages} from './fixtures.mjs';
import {mock} from './mock.mjs';
import {sha,registry,review} from '../src/registry.mjs';
import {github,discover,candidate,checkProposal} from '../src/github.mjs';
import {encode,keyPair,signed,headPath,keysPath,verifyChain,objectPath,signHead} from '../src/trust.mjs';
import {publish} from '../src/publish.mjs';
import {store} from '../src/store.mjs';

function evidence(name,result) {
  if(process.env.MARKET_EVIDENCE)
    writeFileSync(join(process.env.MARKET_EVIDENCE,name+'.json'),encode(result),{flag:'wx'});
}

test('pinned packages through discovery, review, publication, recovery and revocation',async t=>{
  const samples=await packages(t);
  evidence('originals',samples.originals);
  const server=await mock(t,samples);
  const {config,repos,requests}=server;
  const [plugin,theme]=repos;
  const api=github({origin:config.endpoint});
  const storage=store(config);
  const root=keyPair(),operator=keyPair(),keyId='online';
  const policy={format:1,generation:1,revokedKeyIds:[],keys:[{keyId,publicKey:operator.publicKey,purpose:'market-index-release',
    notBefore:'2026-01-01T00:00:00.000Z',notAfter:'2027-01-01T00:00:00.000Z'}]};
  const keys=signed('root',policy,root.privateKey);
  const now='2026-01-02T00:00:00.000Z';
  const settings={storage,api,now,root:root.publicKey,keys,keyId,pem:operator.privateKey};
  const run=overrides=>publish({...settings,...overrides});
  const get=path=>{
    const item=server.objects.get(path);
    return item?.path?createReadStream(item.path):item;
  };
  const verify=(floor,read=get)=>verifyChain(root.publicKey,read,now,floor);
  const inventory=()=>[...server.objects.keys()].sort();
  const deletions=()=>requests.filter(r=>r.method==='DELETE').length;
  const headWrites=()=>requests.filter(r=>r.method==='PUT' && r.url.endsWith('/'+headPath));
  const rows=(await discover(api,new Map(),now)).proposals;
  settings.rows=rows;
  assert.deepEqual(rows.map(r=>r.key),['sample-plugin','sample-theme']);
  for(const row of rows){
    const proposal=review(new Map(),registry([row]),['registry/extensions/'+row.key+'.json']);
    await checkProposal(api,proposal);
  }
  evidence('proposals',rows);
  await t.test('wrong source, wrong topic, corrupt and oversized packages fail before admission',async()=>{
    const read=()=>candidate(api,'1','plugin',now);
    plugin.full_name='another/repo';
    await assert.rejects(read,/URL mismatch/);
    plugin.full_name='demo/plugin';
    await assert.rejects(()=>candidate(api,'1','theme',now),/Topic mismatch/);
    plugin.size=67108865;
    const start=requests.length;
    await assert.rejects(read,/market_package_quota/);
    assert(!requests.slice(start).some(r=>r.url.includes('/releases/assets/')));
    delete plugin.size;
    plugin.checksum='sha256:'+sha('invalid');
    await assert.rejects(read);
    delete plugin.checksum;
    assert.deepEqual((await discover(api,registry(rows),now)).proposals,[]);
  });
  await t.test('wrong bucket produces no traffic, bad authorization fails, first outage recovers',async()=>{
    const before=requests.length;
    assert.throws(()=>store({...config,bucket:['reeflat','releases'].join('-')}),/bucket/);
    for(const path of ['', '/head.json','other/head.json','../keys.json','head.json?x','objects/../keys.json','assets/'+sha('bad')+'.js','snapshots/'+sha('bad')+'.zip'])
      await assert.rejects(storage.put(path,Buffer.alloc(0)),/Invalid path/);
    for(const path of [headPath,'keys.json'])assert.throws(()=>storage.remove(path,'"tag"'));
    assert.equal(requests.length,before);
    await assert.rejects(()=>store({...config,secret:'invalid'}).get(headPath),{status:403});
    await assert.rejects(()=>run(),/initialization/);
    plugin.status=429;
    const first=await run({bootstrap:true});
    assert.equal(first.snapshot.entries[0].health,'stale');
    assert(!first.snapshot.entries[0].release);
    delete plugin.status;
    assert.equal((await run()).snapshot.entries[0].release.version,'1.0.0');
    server.objects=new Map();
  });
  const traceStart=requests.length;
  await t.test('two writers with identical preconditions yield one winner and one 412',async()=>{
    const peer=store(config);
    const compete=async(etag,left,right)=>{
      const results=await Promise.allSettled([storage.put(headPath,Buffer.from(left),etag),peer.put(headPath,Buffer.from(right),etag)]);
      assert.equal(results.filter(r=>r.status==='fulfilled').length,1);
      assert.equal(results.find(r=>r.status==='rejected').reason.status,412);
      assert([left,right].includes(get(headPath).toString()));
    };
    await compete(null,'left','right');
    await compete((await storage.head(headPath)).etag,'a','b');
    server.objects=new Map();
  });
  evidence('contention',requests.slice(traceStart));
  const publicationStart=requests.length;
  const first=await run({bootstrap:true});
  const initial=new Map(server.objects);
  const verified=await verify();
  assert.equal(first.head.sequence,1);
  assert.equal(headWrites().at(-1).condition,'*');
  assert.deepEqual(inventory(),[...verified.verified].sort());
  evidence('initial',{objects:inventory(),...first});
  const unchanged=inventory();
  const v1=first.snapshot.entries;
  const oldZips=v1.map(row=>objectPath(row.release.sha256));
  for(const row of v1){
    assert.deepEqual(Object.keys(row.proof).sort(),'format key keyId ownerId repoId sha256 signature version'.split(' '));
    assert.equal(Buffer.from(row.proof.signature,'base64').length,64);
  }
  plugin.full_name='demo/renamed';
  for(const repo of repos){
    repo.archive=samples[repo.kind].next;
    repo.version='1.0.1';
  }
  await t.test('weak ETag, corrupt staging and 412 preserve the prior head with zero DELETE',async()=>{
    const count=deletions();
    server.weak=true;
    await assert.rejects(()=>run(),/Strong ETag/);
    server.weak=false;
    server.corrupt=objectPath(plugin.archive.sha256);
    await assert.rejects(()=>run(),/Readback/);
    server.corrupt=null;
    server.conflict=true;
    await assert.rejects(()=>run(),{status:412});
    server.conflict=false;
    assert.equal(headWrites().at(-1).status,412);
    assert.equal(deletions(),count);
    assert.deepEqual((await verify()).head,first.head);
  });
  server.objects=new Map(initial);
  const beforeDry=deletions();
  const dry=await run({dry:true});
  assert.equal(deletions(),beforeDry);
  assert(unchanged.every(path=>server.objects.has(path)));
  evidence('dry',{objects:inventory(),cleanup:dry.cleanup});
  server.objects=new Map(initial);
  const upgradeStart=requests.length;
  server.objects.set('other/head.json',Buffer.from('unmanaged'));
  const upgraded=await run();
  assert.equal(get('other/head.json').toString(),'unmanaged');
  server.objects.delete('other/head.json');
  const active=await verify(verified.floor);
  assert.equal(active.head.sequence,2);
  assert.equal(headWrites().at(-1).condition,'"'+sha(initial.get(headPath))+'"');
  assert.deepEqual(upgraded.cleanup.removed,dry.cleanup.candidates);
  assert.equal(upgraded.snapshot.entries[0].repository,plugin.full_name);
  assert(!requests.slice(upgradeStart).some(r=>r.url.startsWith('/search/')));
  assert.deepEqual(inventory(),[...active.verified].sort());
  assert.equal(inventory().filter(path=>path.endsWith('.zip')).length,2);
  for(const path of [first.head.snapshotPath,...oldZips])assert(!get(path));
  for(const row of v1)assert(!get(row.display['README.md'].path));
  for(const row of active.snapshot.entries)assert.equal(row.release.version,'1.0.1');
  for(const [name,value] of Object.entries({head:active.head,snapshot:active.snapshot,keys,proof:active.snapshot.entries.map(r=>r.proof)}))
    evidence(name,value);
  evidence('upgrade',{objects:inventory(),root:root.publicKey,floor:active.floor,cleanup:upgraded.cleanup});
  evidence('requests',requests.slice(publicationStart));
  await t.test('tampering of each signed layer, object or asset and replay are rejected',async()=>{
    for(const path of active.verified){
      const archive=path.endsWith('.zip');
      const changed=archive?Readable.from([Buffer.from('corrupt')]):Buffer.from(get(path));
      if(!archive)changed[changed.length-2]^=1;
      await assert.rejects(()=>verify({},key=>path===key?changed:get(key)));
    }
    const forged=structuredClone(active.snapshot);
    const proof=forged.entries[0].proof;
    const signature=Buffer.from(proof.signature,'base64');
    signature[0]^=1;
    proof.signature=signature.toString('base64');
    const head=signHead(keys,forged,now,keyId,operator.privateKey);
    await assert.rejects(()=>verify({},key=>key===headPath?encode(head):key===head.snapshotPath?encode(forged):get(key)),/release signature/);
    await assert.rejects(()=>verify(active.floor,key=>initial.get(key)),/Sequence rollback/);
  });
  await t.test('source failures retain verified bytes, revocation removes only the target',async()=>{
    const history=[];
    async function expect(health,changes) {
      Object.assign(plugin,changes);
      const result=await run();
      const {snapshot}=await verify();
      history.push({entries:snapshot.entries.map(r=>({key:r.key,health:r.health,hash:r.release.sha256})),diagnostics:result.diagnostics});
      assert.equal(snapshot.entries[0].health,health);
      assert.deepEqual(snapshot.entries[0].release,active.snapshot.entries[0].release);
    }
    await expect('quarantined',{owner:{id:99}});
    await expect('quarantined',{owner:{id:10},version:'1.0.2',archive:samples.breaking});
    await expect('stale',{status:429});
    await expect('unavailable',{status:404});
    await expect('unavailable',{status:200,absent:true});
    await expect('healthy',{absent:false,version:'1.0.1',archive:samples.plugin.next});
    const hash=plugin.archive.sha256;
    theme.status=503;
    const revoked={...rows[0],status:'revoked',revocation:{reason:'withdrawn',revokedAt:now,revokedDigests:[hash]}};
    settings.rows=[revoked,rows[1]];
    await run();
    const {snapshot}=await verify();
    assert.equal(snapshot.entries[0].health,'revoked');
    assert.deepEqual(snapshot.revocations,[{key:revoked.key,...revoked.revocation}]);
    assert(!get(objectPath(hash)) && get(objectPath(theme.archive.sha256)));
    await assert.rejects(()=>run({rows}),/permanent/);
    evidence('health',{history,snapshot});
  });
  await t.test('interrupted rotation fails closed then resumes from signed prior state',async()=>{
    const next=keyPair();
    const updated=signed('root',{...policy,generation:2,revokedKeyIds:[keyId],
      keys:[{...policy.keys[0],keyId:'second',publicKey:next.publicKey}]},root.privateKey);
    const rotate=()=>run({keys:updated,keyId:'second',pem:next.privateKey});
    server.conflict=true;
    const count=deletions();
    await assert.rejects(rotate,{status:412});
    assert.equal(deletions(),count);
    await assert.rejects(()=>verify(),/Keys mismatch/);
    server.conflict=false;
    await rotate();
    const current=await verify(active.floor);
    assert.equal(current.floor.generation,2);
    assert.deepEqual(inventory(),[...current.verified].sort());
    await assert.rejects(()=>run(),/conflict/);
  });
});
