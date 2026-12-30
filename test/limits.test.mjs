import assert from 'node:assert/strict';
import test from 'node:test';
import {execFileSync,spawnSync} from 'node:child_process';
import {createReadStream,existsSync,statSync,writeFileSync,openSync,closeSync,writeSync} from 'node:fs';
import {basename,join,resolve} from 'node:path';
import {Readable} from 'node:stream';
import {author} from './fixtures.mjs';
import {displayFiles,inspect} from '../src/verifier.mjs';
import {withPackages,receive,packageLimit,metadataLimit,bounded} from '../src/transfer.mjs';
import {github} from '../src/github.mjs';

test('Rust rejects unsafe members, corrupted archives and oversized executable entries',async t=>{
  const init=author(t);
  const {dir}=init('theme');
  const plugin=init('plugin');
  for(const cwd of [dir,plugin.dir]){
    execFileSync(process.platform==='win32'?'python':'python3',['-I','-B',resolve('test/archives.py')],{cwd,windowsHide:true});
  }
  const broken=join(dir,'broken.zip');
  writeFileSync(broken,'invalid archive');
  const rejected={};
  for(const [path,expected] of [[broken,'invalid_plugin_package'],[join(dir,'traversal.zip'),'invalid_plugin_package'],
    [join(plugin.dir,'excessive-ratio.zip'),'invalid_plugin_package'],
    [join(plugin.dir,'oversized-entry.zip'),'entry_script_too_large']]){
    const rust=spawnSync(process.env.REEFLAT_VERIFIER,['--market',path],{windowsHide:true});
    assert.equal(rust.status,1);
    const failure=JSON.parse(rust.stdout);
    assert.equal(failure.ok,false);
    assert.equal(failure.diagnostics[0].code,expected);
    await assert.rejects(()=>inspect(path),{code:expected});
    rejected[basename(path)]=expected;
  }
  const path=join(dir,'compressed.zip');
  const report=await inspect(path);
  const {display}=await displayFiles(path,report);
  const name=report.appIcon;
  assert.equal(report.position[name].method,8);
  assert.equal(display[name].sha256,report.display[name].sha256);
  for(const changes of [{offset:-1},{offset:statSync(path).size},{compressedSize:0},{compressedSize:Number.MAX_SAFE_INTEGER},{method:1}]){
    const altered=structuredClone(report);
    Object.assign(altered.position[name],changes);
    await assert.rejects(()=>displayFiles(path,altered));
  }
  const forged=structuredClone(report);
  forged.display[name].sha256='0'.repeat(64);
  await assert.rejects(()=>displayFiles(path,forged),/Display digest/);
  const file=openSync(path,'r+');
  try{
    writeSync(file,Buffer.from([7]),0,1,report.position[name].offset);
  }finally{
    closeSync(file);
  }
  await assert.rejects(()=>displayFiles(path,report));
  await assert.rejects(()=>inspect(path));
  if(process.env.MARKET_EVIDENCE)writeFileSync(join(process.env.MARKET_EVIDENCE,'limits.json'),
    JSON.stringify({rejected,method:8,invalidPositionCases:5,displayDigestRejected:true,modifiedFileRejected:true}),{flag:'wx'});
});

test('private files and bounded streams close on size, transfer and digest failures',async t=>{
  let current,prior;
  await assert.rejects(()=>withPackages(async (path,previous)=>{
    current=path;
    prior=previous;
    await receive(Readable.from([Buffer.from('prior')]),previous);
    if(process.platform!=='win32')assert.equal(statSync(previous).mode&0o777,0o600);
    await receive(createReadStream(previous),path,8);
  }),/Truncated/);
  assert(!existsSync(current) && !existsSync(prior));
  const rejected=Readable.from([Buffer.alloc(1)]);
  await assert.rejects(()=>receive(rejected,undefined,packageLimit+1),{code:'market_package_quota'});
  assert(rejected.destroyed);
  await assert.rejects(()=>bounded(Readable.from([Buffer.alloc(metadataLimit),Buffer.alloc(1)]),metadataLimit),/Response too large/);
  let cancelled=false;
  t.mock.method(globalThis,'fetch',async()=>new Response(new ReadableStream({
    pull(controller){controller.enqueue(new Uint8Array(65536));},
    cancel(){cancelled=true;}
  })));
  const api=github({origin:'http://127.0.0.1:1'});
  await assert.rejects(()=>withPackages(path=>{
    current=path;
    return api.download({repository:'demo/plugin'},{size:packageLimit,assetId:'1'},path);
  }),{code:'market_package_quota'});
  assert(cancelled && !existsSync(current));
});

test('release redirects stay on the approved host list and lose the API credential',async t=>{
  const calls=[];
  const api=github({token:'test'});
  const source={repository:'demo/plugin'};
  const candidate={assetId:'1',size:1};
  let location='https://example.org/archive';
  t.mock.method(globalThis,'fetch',async(url,{headers})=>{
    calls.push(headers.Authorization);
    return url.hostname==='api.github.com'?Response.redirect(location):new Response('x');
  });
  const run=()=>withPackages(path=>api.download(source,candidate,path));
  await assert.rejects(run,/Blocked redirect/);
  location='https://release-assets.githubusercontent.com/archive';
  await run();
  assert.deepEqual(calls,['Bearer test','Bearer test',undefined]);
});
