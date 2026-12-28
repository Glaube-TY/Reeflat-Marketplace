import assert from 'node:assert/strict';
import {readdirSync,readFileSync,lstatSync} from 'node:fs';
import {join} from 'node:path';
import {execFileSync} from 'node:child_process';
import {createHash} from 'node:crypto';

const reserved = new Set('platform reeflat-default kestrel-web reeflat-linear welcome notes tasks launcher files calendar accounting journal capsules assistant'.split(' '));
export const sha = bytes => createHash('sha256').update(bytes).digest('hex');
export const digest = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
export const id = value => typeof value === 'string' && /^[1-9]\d{0,19}$/.test(value) && BigInt(value) <= 18446744073709551615n;
export const timestamp = value => typeof value === 'string' && Number.isFinite(Date.parse(value)) && new Date(value).toISOString() === value;
export const version = value => typeof value === 'string' && value.length <= 64 && /^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)$/.test(value) && value !== '0.0.0';

export function compare(a,b) {
  assert(version(a) && version(b),'Invalid version');
  const right = b.split('.');
  for (const [i,part] of a.split('.').entries()) {
    const delta = BigInt(part) - BigInt(right[i]);
    if (delta) return delta > 0n ? 1 : -1;
  }
  return 0;
}

export function fields(value, required, optional='') {
  assert(value && typeof value === 'object' && !Array.isArray(value),'Expected object');
  const keys = required.split(' ');
  const allowed = new Set([...keys,...optional.split(' ').filter(Boolean)]);
  assert(keys.every(k=>Object.hasOwn(value,k)) && Object.keys(value).every(k=>allowed.has(k)),'Unexpected fields');
}

export function identity(row) {
  assert(typeof row.key === 'string' && row.key.length <= 128 && /^[a-z][a-z0-9]*(?:[._-][a-z0-9]+)*$/.test(row.key) && !reserved.has(row.key),'Reserved or invalid key');
  assert(['plugin','theme'].includes(row.kind) && id(row.ownerId) && id(row.repoId),'Invalid identity');
  assert(typeof row.repository === 'string' && /^[a-z\d](?:[a-z\d-]{0,37}[a-z\d])?\/[\w.-]{1,100}$/i.test(row.repository) &&
    !/\/\.{1,2}$/.test(row.repository) && !row.repository.split('/')[0].includes('--'),'Invalid repository');
}

export function registry(rows) {
  const keys = new Map(), repos = new Set(), names = new Set();
  for (const row of rows) {
    fields(row,'key kind ownerId repoId repository status createdAt updatedAt release','revocation');
    identity(row);
    const name = row.repository.toLowerCase();
    assert(!keys.has(row.key) && !repos.has(row.repoId) && !names.has(name),'Duplicate binding');
    assert(['active','quarantined','revoked'].includes(row.status),'Invalid status');
    assert(timestamp(row.createdAt) && timestamp(row.updatedAt) && row.createdAt <= row.updatedAt,'Invalid audit dates');
    fields(row.release,'version releaseId assetId sha256');
    const release = row.release;
    assert(version(release.version) && id(release.assetId) && id(release.releaseId) && digest(release.sha256),'Invalid release');
    if (row.status === 'revoked') {
      const rev = row.revocation;
      fields(rev,'reason revokedAt','revokedDigests');
      assert(timestamp(rev.revokedAt) && rev.revokedAt >= row.createdAt && rev.revokedAt <= row.updatedAt);
      assert(typeof rev.reason === 'string' && rev.reason.trim() && rev.reason.length <= 512 && !/[\p{Cc}\p{Bidi_Control}]/u.test(rev.reason));
      if ('revokedDigests' in rev) assert(Array.isArray(rev.revokedDigests) && rev.revokedDigests.every(digest));
    } else assert(!('revocation' in row));
    keys.set(row.key,row);
    repos.add(row.repoId);
    names.add(name);
  }
  return keys;
}

export function loadRegistry(root='.') {
  const dir = join(root,'registry/extensions');
  assert(lstatSync(dir).isDirectory());
  return registry(readdirSync(dir).sort().filter(name=>name!=='.gitkeep').map(name=>{
    const file = join(dir,name);
    const stat = lstatSync(file);
    assert(stat.isFile() && stat.size < 16384,'Invalid registry file');
    const bytes = readFileSync(file,'utf8');
    const row = JSON.parse(bytes);
    assert.equal(name,row.key+'.json');
    assert.equal(bytes,JSON.stringify(row,null,2)+'\n','Use the generated proposal format');
    return row;
  }));
}

export function review(base,next,paths,maintainer=false) {
  assert.equal(paths.length,1,'One registry change per PR');
  const match = /^registry\/extensions\/([a-z][a-z0-9._-]*)\.json$/.exec(paths[0]);
  assert(match,'Forbidden PR path');
  const row = next.get(match[1]);
  assert(row,'Cannot remove tombstones');
  for (const [key,old] of base) {
    if (key !== row.key) assert.deepEqual(next.get(key),old,'Unexpected registry change');
    else {
      assert(maintainer && old.status !== 'revoked','Key already bound');
      for (const field of ['repoId','kind','createdAt']) assert.equal(row[field],old[field]);
      assert(row.updatedAt > old.updatedAt);
      if (row.status !== 'active') {
        assert.equal(row.ownerId,old.ownerId);
        assert.deepEqual(row.release,old.release);
      }
    }
  }
  assert(next.size === base.size + Number(!base.has(row.key)));
  assert(base.has(row.key) || row.status === 'active');
  return row;
}

export function reviewTree(root,baseCommit,maintainer=false) {
  assert(/^[a-f0-9]{40}$/.test(baseCommit));
  const git = (...args) => execFileSync('git',args,{cwd:root,encoding:'utf8'}).split('\0').filter(Boolean);
  const paths = git('diff','--no-renames','--name-only','-z',baseCommit,'HEAD','--');
  assert(paths.length===1 && /^registry\/extensions\/[a-z0-9._-]+\.json$/.test(paths[0]),'Forbidden PR path');
  assert(git('ls-tree','-z','HEAD','--',paths[0])[0]?.startsWith('100644 blob '),'Expected regular file');
  return review(loadRegistry(),loadRegistry(root),paths,maintainer);
}
