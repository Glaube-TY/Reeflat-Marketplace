import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {mkdtemp,open,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';

export const metadataLimit=4*1024*1024;
export const packageLimit=64*1024*1024;
export const packageTimeout=180000;

export function checkSize(size) {
  if(size>packageLimit)throw Object.assign(Error('market_package_quota: 64 MiB maximum. Request manual review from the marketplace maintainers.'),{code:'market_package_quota'});
  assert(Number.isSafeInteger(size) && size>=0,'Invalid package size');
}

export async function withPackages(action) {
  const folder=await mkdtemp(join(tmpdir(),'market-'));
  try {
    return await action(join(folder,'package.zip'),join(folder,'previous.zip'));
  } finally {
    await rm(folder,{recursive:true,force:true,maxRetries:3});
  }
}

export async function receive(stream,path,declared=stream.headers?.['content-length']) {
  const hash=createHash('sha256');
  let file,size=0;
  try {
    if(declared!=null)checkSize(Number(declared));
    if(path)file=await open(path,'wx',0o600);
    for await(const chunk of stream){
      size+=chunk.length;
      checkSize(size);
      hash.update(chunk);
      if(file)await file.writeFile(chunk);
    }
    if(declared!=null)assert.equal(size,Number(declared),'Truncated package');
    return {path,size,sha256:hash.digest('hex')};
  }finally{
    stream.destroy();
    await file?.close();
  }
}

export function responseLimit(key) {
  if(key.startsWith('snapshots/'))return 16*1024*1024;
  return key.startsWith('assets/')?786432:metadataLimit;
}

export async function bounded(stream,maximum) {
  const chunks=[];
  let size=0;
  for await(const chunk of stream){
    size+=chunk.length;
    assert(size<=maximum,'Response too large');
    chunks.push(chunk);
  }
  return Buffer.concat(chunks,size);
}
