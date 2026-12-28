import test from 'node:test';
import assert from 'node:assert/strict';
import {registry,review,compare} from '../src/registry.mjs';

const createdAt='2026-01-01T00:00:00.000Z';
const row={key:'alpha',kind:'plugin',ownerId:'1',repoId:'2',repository:'example/alpha',status:'active',
  createdAt,updatedAt:createdAt,release:{version:'1.0.0',releaseId:'3',assetId:'4',sha256:'a'.repeat(64)}};
const path='registry/extensions/alpha.json';

test('global keys, repository bindings and permanent tombstones',()=>{
  for(const status of ['active','revoked','quarantined']){
    const entry={...row,status};
    if(status==='revoked')entry.revocation={reason:'withdrawn',revokedAt:createdAt};
    for(const conflict of [{kind:'theme',repoId:'9',repository:'another/repo'},{key:'other',repository:'other/name'}])
      assert.throws(()=>registry([entry,{...row,...conflict}]),/Duplicate binding/);
    assert.throws(()=>review(registry([entry]),registry([row]),[path]));
    assert.throws(()=>review(registry([entry]),registry([]),[path],true));
  }
  for(const key of ['notes','assistant','platform','kestrel-web','x..x','Bad','a/../b'])
    assert.throws(()=>registry([{...row,key}]));
  for(const ownerId of [0,'0','01','18446744073709551616',2])
    assert.throws(()=>registry([{...row,ownerId}]));
  assert(compare('1.10.0','1.2.0')>0);
});

test('community PRs cannot replace or transfer an existing key or change automation',()=>{
  const next=registry([row]);
  assert.equal(review(new Map(),next,[path]),row);
  for(const other of ['.github/workflows/publish.yml','src/registry.mjs','verifier.json']){
    assert.throws(()=>review(new Map(),next,[path,other]));
    assert.throws(()=>review(new Map(),next,[other]));
  }
  const change=registry([{...row,ownerId:'55',updatedAt:'2026-01-02T00:00:00.000Z'}]);
  assert.throws(()=>review(next,change,[path]));
  assert.equal(review(next,change,[path],true).ownerId,'55');
});
