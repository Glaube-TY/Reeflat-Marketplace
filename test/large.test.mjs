import test from 'node:test';
import assert from 'node:assert/strict';
import {execFileSync,spawnSync} from 'node:child_process';
import {createReadStream,writeFileSync,copyFileSync,truncateSync,statSync,renameSync,mkdirSync,appendFileSync,existsSync} from 'node:fs';
import {join,resolve,dirname} from 'node:path';
import {author} from './fixtures.mjs';
import {mock} from './mock.mjs';
import {github,candidate,checkProposal} from '../src/github.mjs';
import {store} from '../src/store.mjs';
import {publish} from '../src/publish.mjs';
import {objectPath,keyPair,signed} from '../src/trust.mjs';
import {inspect,displayFiles} from '../src/verifier.mjs';
import {receive} from '../src/transfer.mjs';

const mib=1024*1024;
function sizedArchive({dir,file,manifest,pack},kind) {
  const resource=kind==='theme'?'font.woff2':'dictionary.bin';
  const padding=join(dir,resource);
  const zip=join(dir,'package.zip');
  manifest.preview='preview.png';
  manifest.url='https://github.com/demo/'+kind;
  copyFileSync(join(dir,manifest.appIcon),join(dir,manifest.preview));
  manifest.files.push(resource,manifest.preview);
  if(kind==='theme')manifest.appearance.resources.push(resource);
  else manifest.resources={terms:resource};
  writeFileSync(file,JSON.stringify(manifest));
  writeFileSync(padding,'');
  truncateSync(padding,10000000);
  pack();
  const overhead=statSync(zip).size-10000000;
  return async (size,version)=>{
    manifest.version=version;
    writeFileSync(file,JSON.stringify(manifest));
    truncateSync(padding,size-overhead);
    pack();
    const path=join(dir,version+'.zip');
    renameSync(zip,path);
    const result=await receive(createReadStream(path));
    assert.equal(result.size,size);
    return {...result,path};
  };
}

test('exact public quotas with verified upgrade, signed mirror, contention and collection',async t=>{
  const init=author(t);
  const project=init('plugin');
  const pack=sizedArchive(project,'plugin');
  const first=await pack(16*mib,'1.0.0');
  const theme=await sizedArchive(init('theme'),'theme')(16*mib,'1.0.0');
  const server=await mock(t,{plugin:{first},theme:{first:theme}});
  const [repo]=server.repos;
  const api=github({origin:server.config.endpoint});
  const storage=store(server.config);
  const root=keyPair(),operator=keyPair(),keyId='online';
  const now=new Date().toISOString();
  const keys=signed('root',{format:1,generation:1,revokedKeyIds:[],keys:[{keyId,publicKey:operator.publicKey,
    purpose:'market-index-release',notBefore:new Date(Date.now()-60000).toISOString(),
    notAfter:new Date(Date.now()+86400000).toISOString()}]},root.privateKey);
  const rows=[await candidate(api,'1','plugin',now),await candidate(api,'2','theme',now)];
  for(const row of rows)await checkProposal(api,row);
  const run=()=>publish({storage,api,rows,root:root.publicKey,keys,keyId,pem:operator.privateKey,now,bootstrap:true});
  const results=[];
  let previous;
  for(const [index,units] of [16,32,64].entries()){
    repo.version='1.0.'+index;
    repo.archive=index?await pack(units*mib,repo.version):first;
    const {path,sha256,size}=repo.archive;
    const report=await inspect(path,previous?.path);
    const {display}=await displayFiles(path,report);
    assert.deepEqual(Object.keys(display).sort(),['README.md','icon.png','preview.png']);
    const start=server.requests.length;
    let conflictDeletes=0;
    if(units===64){
      server.conflict=true;
      await assert.rejects(run,{status:412});
      server.conflict=false;
      conflictDeletes=server.requests.slice(start).filter(row=>row.method==='DELETE').length;
      assert.equal(conflictDeletes,0);
      assert(server.objects.has(objectPath(previous.sha256)));
    }
    const {snapshot,cleanup}=await run();
    const entry=snapshot.entries.find(row=>row.kind==='plugin');
    assert.equal(entry.health,'healthy');
    assert.equal(entry.release.sha256,sha256);
    assert.deepEqual(entry.display,display);
    const stored=server.objects.get(objectPath(sha256));
    assert.equal(stored.size,size);
    const zips=[...server.objects.keys()].filter(key=>key.endsWith('.zip'));
    assert.deepEqual(zips.sort(),[objectPath(sha256),objectPath(theme.sha256)].sort());
    if(previous){
      assert(cleanup.removed.includes(objectPath(previous.sha256)));
      assert(!existsSync(previous.stored));
    }
    const requests=server.requests.slice(start);
    const transfers=requests.filter(row=>row.url.endsWith(objectPath(sha256)) && row.status===200);
    const puts=transfers.filter(row=>row.method==='PUT' && row.condition==='*' && row.size===size).length;
    const gets=transfers.filter(row=>row.method==='GET' && row.size===size).length;
    assert.equal(puts,1);
    assert(gets>=3);
    assert(requests.some(row=>row.url.includes('/releases/assets/') && row.size===size));
    results.push({size,sha256,version:repo.version,display,puts,gets,conflictDeletes,removed:cleanup.removed,retained:zips});
    previous={...repo.archive,stored:stored.path};
  }
  const mirror=join(project.dir,'mirror');
  for(const [key,item] of server.objects){
    const target=join(mirror,key);
    mkdirSync(dirname(target),{recursive:true});
    if(item.path)copyFileSync(item.path,target);
    else writeFileSync(target,item);
  }
  writeFileSync(join(mirror,'root.txt'),root.publicKey);
  const verify=()=>execFileSync(process.execPath,[resolve('src/offline.mjs'),'verify',mirror,join(mirror,'root.txt')],{windowsHide:true,stdio:'pipe'});
  const verified=JSON.parse(verify());
  assert.equal(verified.objects,server.objects.size);
  truncateSync(join(mirror,objectPath(previous.sha256)),previous.size-1);
  assert.throws(verify,/Object digest mismatch/);
  appendFileSync(previous.path,Buffer.alloc(1));
  const oversized=statSync(previous.path).size;
  assert.equal(oversized,64*mib+1);
  const verdict=spawnSync(process.env.REEFLAT_VERIFIER,['--market',previous.path],{windowsHide:true});
  assert.equal(verdict.status,1);
  const code=JSON.parse(verdict.stdout).diagnostics[0].code;
  assert.equal(code,'market_package_quota');
  await assert.rejects(()=>inspect(previous.path),{code});
  const advertised=server.requests.length;
  repo.size=oversized;
  await assert.rejects(()=>candidate(api,'1','plugin',now),{code,message:/manual review/});
  assert(!server.requests.slice(advertised).some(row=>row.url.includes('/releases/assets/')));
  repo.size=64*mib;
  await assert.rejects(()=>candidate(api,'1','plugin',now),{code});
  assert(server.requests.at(-1).url.includes('/releases/assets/'));
  const proof={results,theme:{size:theme.size,sha256:theme.sha256},verified,operations:server.requests.length,
    oversized,code,advertisedRejected:true,streamRejected:true,offlineTamperRejected:true};
  if(process.env.MARKET_EVIDENCE)writeFileSync(join(process.env.MARKET_EVIDENCE,'large.json'),JSON.stringify(proof),{flag:'wx'});
  console.log('streamed bytes',results.map(row=>row.size),'theme',theme.size,'verified',verified.objects);
});
