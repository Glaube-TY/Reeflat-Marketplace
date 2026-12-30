import test from 'node:test';
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {mkdtempSync,mkdirSync,writeFileSync,readFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join,resolve} from 'node:path';
import {encode,signHead,decode} from '../src/trust.mjs';

test('offline commands generate distinct keys, delegate and verify a local mirror',t=>{
  const dir=mkdtempSync(join(tmpdir(),'offline-'));
  t.after(()=>rmSync(dir,{recursive:true,force:true}));
  const invoke=(...args)=>execFileSync(process.execPath,[resolve('src/offline.mjs'),...args],{cwd:dir,windowsHide:true});
  for(const role of ['root','operator'])invoke('generate',role);
  const read=path=>readFileSync(join(dir,path),'utf8');
  assert.notEqual(read('operator/public.txt'),read('root/public.txt'));
  const now=Date.now();
  const policy={format:1,generation:1,keys:[{keyId:'operator',purpose:'market-index-release',publicKey:read('operator/public.txt'),
    notBefore:new Date(now-60000).toISOString(),notAfter:new Date(now+3600000).toISOString()}],revokedKeyIds:[]};
  mkdirSync(join(dir,'snapshots'),{recursive:true});
  writeFileSync(join(dir,'policy.json'),encode(policy));
  invoke('delegate','root','policy.json','keys.json');
  const keys=decode(readFileSync(join(dir,'keys.json')));
  const snapshot={format:1,sequence:1,entries:[],revocations:[]};
  const head=signHead(keys,snapshot,new Date(now).toISOString(),'operator',read('operator/private.pem'));
  writeFileSync(join(dir,'head.json'),encode(head));
  writeFileSync(join(dir,head.snapshotPath),encode(snapshot));
  const result=JSON.parse(invoke('verify','.','root/public.txt'));
  assert.equal(result.objects,3);
  writeFileSync(join(dir,'floor.json'),encode(result.floor));
  assert.deepEqual(JSON.parse(invoke('verify','.','root/public.txt','floor.json')),result);
});
