import test from 'node:test';
import assert from 'node:assert/strict';
import {keyPair,checkKeys,checkHead,signHead,decode,encode,signed,verifyChain} from '../src/trust.mjs';

test('delegation, time window, key rotation, domain and sequence checks',async()=>{
  const root=keyPair(),op=keyPair(),now='2026-01-02T00:00:00.000Z';
  const policy={format:1,generation:1,revokedKeyIds:[],keys:[{keyId:'one',publicKey:op.publicKey,purpose:'market-index-release',
    notBefore:'2026-01-01T00:00:00.000Z',notAfter:'2027-01-01T00:00:00.000Z'}]};
  const keys=signed('root',policy,root.privateKey);
  const snapshot={format:1,sequence:1,entries:[],revocations:[]};
  const head=signHead(keys,snapshot,now,'one',op.privateKey);
  const get=path=>encode(path==='v1/head.json'?head:path==='v1/keys.json'?keys:snapshot);
  const {floor}=await verifyChain(root.publicKey,get,now);
  await verifyChain(root.publicKey,get,now,floor);
  assert.throws(()=>checkHead(root.publicKey,keys,head,head.expiresAt));
  assert.throws(()=>checkHead(root.publicKey,keys,head,now,{sequence:2}));
  assert.throws(()=>checkHead(root.publicKey,keys,head,now,{...floor,headSha256:'a'.repeat(64)}));
  assert.throws(()=>checkKeys(keys,root.publicKey,2));
  assert.throws(()=>checkKeys(keys,op.publicKey));
  assert.throws(()=>decode(Buffer.from('{"a":1,"a":1}')));
  const {signature,...payload}=head;
  assert.throws(()=>checkHead(root.publicKey,keys,signed('release',payload,op.privateKey),now),/signature/);
  const revoked=signed('root',{...policy,generation:2,revokedKeyIds:['one']},root.privateKey);
  assert.throws(()=>signHead(revoked,snapshot,now,'one',op.privateKey),/Revoked/);
});
