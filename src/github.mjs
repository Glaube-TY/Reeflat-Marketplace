import assert from 'node:assert/strict';
import {registry,identity,version,compare,id,digest,sha} from './registry.mjs';
import {limit,inspect,matchSource} from './verifier.mjs';

function numeric(value) {
  assert(typeof value==='string' || Number.isSafeInteger(value));
  assert(id(String(value)),'Invalid GitHub ID');
  return String(value);
}

function unavailable(message) {
  throw Object.assign(Error(message),{health:'unavailable'});
}

export async function bounded(response,maximum) {
  if (Number(response.headers.get('content-length'))>maximum) {
    await response.body?.cancel();
    throw Error('Response too large');
  }
  let length=0;
  const chunks=[];
  for await (const chunk of response.body) {
    length+=chunk.length;
    assert(length<=maximum,'Response too large');
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

export function github({origin='https://api.github.com',token}={}) {
  assert(origin==='https://api.github.com' || /^http:\/\/127\.0\.0\.1:\d+$/.test(origin));
  async function request(path,binary=false) {
    let url=new URL(origin+path);
    for(let hop=0;hop<=3;hop++){
      const headers={Accept:binary?'application/octet-stream':'application/vnd.github+json'};
      if(token && url.origin===origin) headers.Authorization='Bearer '+token;
      let response;
      try {
        response=await fetch(url,{headers,redirect:'manual',signal:AbortSignal.timeout(20000)});
      } catch {
        throw Object.assign(Error('Network unavailable'),{health:'stale'});
      }
      if(response.status===200){
        const bytes=await bounded(response,limit);
        return binary?bytes:JSON.parse(bytes);
      }
      await response.body?.cancel();
      if([301,302,303,307,308].includes(response.status)){
        const location=response.headers.get('location');
        assert(location);
        url=new URL(location,url);
        assert(!url.username && !url.password && (url.origin===origin ||
          binary && ['https://release-assets.githubusercontent.com','https://objects.githubusercontent.com'].includes(url.origin)),'Blocked redirect');
        continue;
      }
      if([404,410].includes(response.status))unavailable('Source missing');
      throw Object.assign(Error('GitHub '+response.status),{health:'stale'});
    }
    throw Error('Redirect limit');
  }

  async function* pages(path,search=false) {
    for(let page=1;page<=100;page++){
      const result=await request(path+(path.includes('?')?'&':'?')+'per_page=100&page='+page);
      if(search && (result.incomplete_results || result.total_count>1000))
        throw Object.assign(Error('Incomplete topic results; narrow the search window'),{health:'stale'});
      const values=search?result.items:result;
      assert(Array.isArray(values));
      yield* values;
      if(values.length<100 || search && page*100>=result.total_count)return;
    }
    throw Error('Page limit');
  }

  async function repository(repoId,kind) {
    assert(id(repoId));
    const repo=await request('/repositories/'+repoId);
    assert.equal(numeric(repo.id),repoId);
    if(repo.archived || repo.disabled || repo.private) unavailable('Repository unavailable');
    const source={repoId,kind,ownerId:numeric(repo.owner.id),repository:repo.full_name};
    identity({...source,key:'candidate'});
    return source;
  }

  async function stable(source) {
    let best;
    for await(const item of pages('/repos/'+source.repository+'/releases')){
      const tag=item.tag_name;
      if(item.draft || item.prerelease || !item.published_at || !tag?.startsWith('v') || !version(tag.slice(1))) continue;
      const value=tag.slice(1);
      if(!best || compare(value,best.version)>0) best={version:value,releaseId:numeric(item.id)};
    }
    if(!best)unavailable('No stable release');
    const files=[];
    for await(const asset of pages('/repos/'+source.repository+'/releases/'+best.releaseId+'/assets')){
      if(asset.name==='package.zip') files.push(asset);
    }
    if(!files.length)unavailable('Missing package');
    assert.equal(files.length,1,'Ambiguous asset');
    const asset=files[0];
    assert(asset.state==='uploaded' && Number.isSafeInteger(asset.size) && asset.size>0 && asset.size<=limit,'Invalid asset size or state');
    return {...best,assetId:numeric(asset.id),size:asset.size,checksum:asset.digest};
  }

  async function download(source,candidate) {
    const bytes=await request('/repos/'+source.repository+'/releases/assets/'+candidate.assetId,true);
    assert.equal(bytes.length,candidate.size,'Truncated asset');
    const sha256=sha(bytes);
    if(candidate.checksum!=null)assert.equal(candidate.checksum,'sha256:'+sha256,'Asset checksum mismatch');
    const {version,releaseId,assetId}=candidate;
    return {bytes,release:{version,releaseId,assetId,sha256}};
  }

  async function* topics(kind,range='') {
    const query='topic:reeflat-'+kind+' is:public'+(range?' created:'+range:'');
    for await(const item of pages('/search/repositories?q='+encodeURIComponent(query),true))yield numeric(item.id);
  }
  return {topics,repository,stable,download};
}

export async function candidate(api,repoId,kind,now) {
  const source=await api.repository(repoId,kind);
  const {bytes,release}=await api.download(source,await api.stable(source));
  const report=inspect(bytes);
  matchSource(report,source,release);
  assert.deepEqual(await api.repository(repoId,kind),source,'Repository changed during inspection');
  const row={key:report.key,...source,status:'active',createdAt:now,updatedAt:now,release};
  registry([row]);
  return row;
}

export async function discover(api,bindings,now,range='') {
  const known=[...bindings.values()],proposals=[],diagnostics=[];
  const ids=new Set(known.map(row=>row.repoId));
  for(const kind of ['plugin','theme']){
    for await(const repoId of api.topics(kind,range)){
      if(ids.has(repoId))continue;
      try{
        const row=await candidate(api,repoId,kind,now);
        registry([...known,...proposals,row]);
        ids.add(repoId);
        proposals.push(row);
      }catch(error){
        if(error.health==='stale')throw error;
        diagnostics.push({repoId,kind,reason:error.message.slice(0,128)});
      }
    }
  }
  return {proposals,diagnostics};
}

export async function checkProposal(api,row) {
  if(row.status!=='active')return;
  const actual=await candidate(api,row.repoId,row.kind,row.createdAt);
  assert.deepEqual({...actual,updatedAt:row.updatedAt},row,'Release or binding changed');
}

export async function poll(api,row,prior,previous) {
  if(row.status!=='active')return {health:row.status};
  try{
    const source=await api.repository(row.repoId,row.kind);
    assert.equal(source.ownerId,row.ownerId,'Repository transferred');
    const latest=await api.stable(source);
    const basis=prior?.release || row.release;
    const delta=compare(latest.version,basis.version);
    if(delta<0) unavailable('Published release removed');
    if(!prior)assert.equal(delta,0,'First release must match review');
    if(prior && !prior.release && delta>0)throw Error('Reviewed baseline is unavailable');
    if(prior?.release && !delta && basis.assetId===latest.assetId && basis.releaseId===latest.releaseId &&
       latest.checksum==='sha256:'+basis.sha256 && latest.size===previous.length)
      return {health:'healthy',repository:source.repository};
    const {bytes,release}=await api.download(source,latest);
    if(!delta) {
      assert.equal(release.sha256,basis.sha256,'Same version changed');
      if(!prior?.release) assert.deepEqual(release,basis,'Reviewed release changed');
      else return {health:'healthy',repository:source.repository};
    }
    assert(digest(release.sha256));
    const report=inspect(bytes,previous);
    matchSource(report,{...source,key:row.key},release);
    const current=await api.repository(row.repoId,row.kind);
    assert.deepEqual(current,source,'Repository changed during inspection');
    return {health:'healthy',repository:source.repository,release,bytes,report};
  }catch(error){
    const transient=['TimeoutError','AbortError'].includes(error.name) || error.cause?.code==='UND_ERR_SOCKET';
    return {health:error.health || (transient?'stale':'quarantined'),reason:error.message.slice(0,160)};
  }
}
