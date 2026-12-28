import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {mkdtempSync,writeFileSync,unlinkSync,rmdirSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join,isAbsolute,extname} from 'node:path';
import {inflateRawSync} from 'node:zlib';
import pin from '../verifier.json' with {type:'json'};
import {sha} from './registry.mjs';

export const limit = 4 * 1024 * 1024;

export function inspect(bytes,previous) {
  const binary = process.env.REEFLAT_VERIFIER;
  assert(binary && isAbsolute(binary),'Set REEFLAT_VERIFIER to the pinned binary');
  assert(Buffer.isBuffer(bytes) && bytes.length <= limit,'Package too large');
  const args = ['--market'];
  let folder;
  try {
    if (previous) {
      folder = mkdtempSync(join(tmpdir(),'market-'));
      const path = join(folder,'previous.zip');
      writeFileSync(path,previous,{flag:'wx',mode:0o600});
      args.push('--previous',path);
    }
    const env = Object.fromEntries(['SystemRoot','WINDIR','TEMP','TMP','TMPDIR'].filter(k=>process.env[k]).map(k=>[k,process.env[k]]));
    const child = spawnSync(binary,[...args,'-'],{input:bytes,env,windowsHide:true,timeout:15000});
    if (child.error || child.signal) throw Error('Verifier execution failed');
    const result = JSON.parse(child.stdout);
    assert.equal(result.verifierVersion,pin.version);
    assert.deepEqual(result.features,pin.features);
    assert.equal(result.packageSha256,sha(bytes));
    if (child.status !== 0 || !result.ok) throw Error(result.diagnostics[0]?.code || 'Package rejected');
    return result;
  } finally {
    if (folder) {
      unlinkSync(join(folder,'previous.zip'));
      rmdirSync(folder);
    }
  }
}

export function matchSource(result,repo,release) {
  assert.equal(result.kind,repo.kind,'Topic mismatch');
  assert.equal(result.version,release.version,'Tag mismatch');
  assert.equal(result.url.toLowerCase(),'https://github.com/'+repo.repository.toLowerCase(),'Repository URL mismatch');
  if (repo.key) assert.equal(result.key,repo.key,'Key mismatch');
  if (release.sha256) assert.equal(result.packageSha256,release.sha256,'Digest mismatch');
}

export function displayFiles(zip,report) {
  assert.equal(sha(zip),report.packageSha256);
  const assets = new Map();
  const display = {};
  let cursor = zip.readUInt32LE(zip.length-6);
  for (const end=zip.length-22;cursor<end;) {
    const length = zip.readUInt16LE(cursor+28);
    const name = zip.toString('ascii',cursor+46,cursor+46+length);
    if (Object.hasOwn(report.display,name)) {
      const expected = report.display[name];
      const start = zip.readUInt32LE(cursor+42)+30+length;
      const raw = zip.subarray(start,start+zip.readUInt32LE(cursor+20));
      const content = zip.readUInt16LE(cursor+10)===0 ? raw : inflateRawSync(raw,{maxOutputLength:expected.size});
      assert.equal(content.length,expected.size);
      assert.equal(sha(content),expected.sha256);
      const path = 'v1/assets/'+expected.sha256+extname(name);
      assets.set(path,content);
      display[name] = {...expected,path};
    }
    cursor += 46+length;
  }
  assert.equal(Object.keys(display).length,Object.keys(report.display).length);
  return {assets,display};
}
