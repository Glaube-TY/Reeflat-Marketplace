import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {createReadStream,statSync} from 'node:fs';
import {resolve,extname,isAbsolute} from 'node:path';
import {pipeline} from 'node:stream/promises';
import {crc32,createInflateRaw} from 'node:zlib';
import pin from '../verifier.json' with {type:'json'};
import {sha} from './registry.mjs';
import {bounded,checkSize,packageTimeout,receive} from './transfer.mjs';

function checkedPath(path) {
  const file=statSync(path);
  assert(file.isFile(),'Expected package file');
  checkSize(file.size);
  return resolve(path);
}

export async function inspect(path,previous,expected) {
  const binary=process.env.REEFLAT_VERIFIER;
  assert(binary && isAbsolute(binary),'Set REEFLAT_VERIFIER to the pinned binary');
  const args=['--market'];
  if(previous)args.push('--previous',checkedPath(previous));
  args.push(checkedPath(path));
  const hash=expected??(await receive(createReadStream(path))).sha256;
  const env=Object.fromEntries(['SystemRoot','WINDIR','TEMP','TMP','TMPDIR'].filter(k=>process.env[k]).map(k=>[k,process.env[k]]));
  const child=spawnSync(binary,args,{env,windowsHide:true,timeout:packageTimeout,stdio:['ignore','pipe','pipe']});
  if(child.error || child.signal)throw Error('Verifier execution failed');
  const result=JSON.parse(child.stdout);
  assert.equal(result.verifierVersion,pin.version);
  assert.deepEqual(result.features,pin.features);
  if(child.status!==0 || result.ok!==true){
    const diagnostic=result.diagnostics?.[0];
    assert(child.status===1 && result.ok===false && typeof diagnostic?.code==='string' && /^[a-z0-9_]+$/.test(diagnostic.code),'Invalid verifier response');
    throw Object.assign(Error(diagnostic.code+': '+diagnostic.message),{code:diagnostic.code});
  }
  assert.deepEqual(result.diagnostics,[]);
  assert.equal(result.packageSha256,hash,'Package digest mismatch');
  return result;
}

export function matchSource(result,repo,release) {
  assert.equal(result.kind,repo.kind,'Topic mismatch');
  assert.equal(result.version,release.version,'Tag mismatch');
  assert.equal(result.url.toLowerCase(),'https://github.com/'+repo.repository.toLowerCase(),'Repository URL mismatch');
  if (repo.key) assert.equal(result.key,repo.key,'Key mismatch');
  if (release.sha256) assert.equal(result.packageSha256,release.sha256,'Digest mismatch');
}

export async function displayFiles(path,report) {
  const size=statSync(path).size;
  checkSize(size);
  const assets=new Map(),display={};
  assert.deepEqual(Object.keys(report.position).sort(),Object.keys(report.display).sort());
  for(const [name,expected] of Object.entries(report.display)){
    const {offset,compressedSize,method,crc32:checksum}=report.position[name];
    assert(Number.isSafeInteger(offset) && offset>=0 && Number.isSafeInteger(compressedSize) &&
      compressedSize>0 && offset+compressedSize<=size,'Invalid display range');
    assert(method===0 || method===8,'Invalid compression method');
    assert(Number.isSafeInteger(expected.size) && expected.size>0 && expected.size<=786432,'Invalid display size');
    const file=createReadStream(path,{start:offset,end:offset+compressedSize-1});
    const inflate=method===8?createInflateRaw():null;
    const content=await pipeline(file,...(inflate?[inflate]:[]),stream=>bounded(stream,expected.size));
    assert.equal(file.bytesRead,compressedSize);
    if(inflate)assert.equal(inflate.bytesWritten,compressedSize);
    assert.equal(content.length,expected.size);
    assert.equal(sha(content),expected.sha256,'Display digest mismatch');
    assert.equal(crc32(content),checksum);
    const target='assets/'+expected.sha256+extname(name);
    assets.set(target,content);
    display[name]={...expected,path:target};
  }
  return {assets,display};
}
