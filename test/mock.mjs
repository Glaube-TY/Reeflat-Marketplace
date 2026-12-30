import {createServer} from 'node:http';
import {createReadStream,mkdtempSync,rmSync,unlinkSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {pipeline} from 'node:stream/promises';
import {bounded,receive,responseLimit} from '../src/transfer.mjs';
import {once} from 'node:events';
import {createHmac,randomBytes} from 'node:crypto';
import assert from 'node:assert/strict';
import {sha} from '../src/registry.mjs';
import {headPath} from '../src/trust.mjs';

function validateSignature(req,hash,config) {
  const h=req.headers,date=h['x-amz-date'];
  assert.match(date,/^\d{8}T\d{6}Z$/);
  assert.equal(h['accept-encoding'],'identity');
  assert.equal(h['x-amz-content-sha256'],hash);
  const [path,query='']=req.url.split('?');
  assert.equal(query,query.split('&').sort().join('&'));
  const names=Object.keys(h).filter(k=>/^(?:host|if-match|if-none-match|x-amz-.+)$/.test(k)).sort();
  const canonical=[req.method,path,query,...names.map(k=>k+':'+h[k].trim()),'',names.join(';'),hash].join('\n');
  const scope=[date.slice(0,8),'auto','s3','aws4_request'];
  const mac=(key,text)=>createHmac('sha256',key).update(text).digest();
  let key='AWS4'+config.secret;
  for(const part of scope)key=mac(key,part);
  const signature=mac(key,['AWS4-HMAC-SHA256',date,scope.join('/'),sha(canonical)].join('\n')).toString('hex');
  const expected='AWS4-HMAC-SHA256 Credential='+config.accessKey+'/'+scope.join('/')+', SignedHeaders='+names.join(';')+', Signature='+signature;
  return h.authorization===expected;
}

function listing(search,objects) {
  assert.equal(search.has('prefix'),false);
  assert.equal(search.get('encoding-type'),'url');
  assert.equal(search.get('list-type'),'2');
  const offset=parseInt(search.get('continuation-token')??'0',10);
  const names=[...objects.keys()].sort();
  const entries=names.slice(offset,offset+4).map(key=>'<Contents><Key>'+encodeURIComponent(key)+'</Key></Contents>');
  const more=offset+4<names.length;
  const cursor=more?'<NextContinuationToken>'+(offset+4)+'+/=</NextContinuationToken>':'';
  return '<ListBucketResult><IsTruncated>'+more+'</IsTruncated>'+entries.join('')+cursor+'</ListBucketResult>';
}

export async function mock(t,samples) {
  const root=mkdtempSync(join(tmpdir(),'bucket-'));
  t.after(()=>rmSync(root,{recursive:true,force:true}));
  const config={accessKey:randomBytes(12).toString('hex'),secret:randomBytes(24).toString('hex'),bucket:'reeflat-market',local:true};
  const repos=['plugin','theme'].map((kind,i)=>({id:i+1,kind,owner:{id:i+10},full_name:'demo/'+kind,
    version:'1.0.0',archive:samples[kind].first}));
  const state={config,repos,objects:new Map(),requests:[],failures:[]};
  const server=createServer(async(req,res)=>{
    const {method,url,headers}=req;
    const {pathname,searchParams}=new URL(url,config.endpoint);
    const record={method,url};
    state.requests.push(record);
    function send(status,result='',etag) {
      record.status=status;
      if(etag)res.setHeader('ETag',etag);
      res.writeHead(status);
      if(result?.path){
        record.size=result.size;
        return pipeline(createReadStream(result.path),res);
      }
      res.end(Buffer.isBuffer(result)||typeof result==='string'?result:JSON.stringify(result));
    }
    try {
      if(pathname.startsWith('/reeflat-market')){
        const path=pathname.slice('/reeflat-market/'.length);
        const upload=method==='PUT' && path.startsWith('objects/');
        if(upload)assert(req.headers['content-length']);
        const bytes=upload?await receive(req,join(root,state.requests.length+'.zip'),headers['content-length']):await bounded(req,responseLimit(path));
        const hash=upload?bytes.sha256:sha(bytes);
        if(upload)record.size=bytes.size;
        if(!validateSignature(req,hash,config))return send(403);
        const objects=state.objects;
        if(!path)return send(200,listing(searchParams,objects));
        const prior=objects.get(path);
        const etag=prior && '"'+(prior.sha256??sha(prior))+'"';
        if(method==='GET'||method==='HEAD'){
          if(!prior)return send(404);
          const reply=state.corrupt===path?Buffer.from('corrupt'):prior;
          return await send(200,method==='HEAD'?'':reply,state.weak?'W/'+etag:etag);
        }
        record.condition=headers['if-match']??headers['if-none-match'];
        if(state.conflict && path===headPath)return send(412);
        if(headers['if-match']?headers['if-match']!==etag:headers['if-none-match']!=='*'||prior)return send(412);
        if(method==='DELETE'){
          assert(prior);
          if(prior.path)unlinkSync(prior.path);
          objects.delete(path);
          return send(204);
        }
        assert.equal(method,'PUT');
        objects.set(path,bytes);
        return send(200,'','"'+hash+'"');
      }
      assert.equal(method,'GET');
      if(pathname==='/search/repositories'){
        const items=repos.filter(repo=>searchParams.get('q').startsWith('topic:reeflat-'+repo.kind+' ')).map(({id})=>({id}));
        return send(200,{items,total_count:items.length});
      }
      for(const repo of repos){
        const {id,owner,full_name,version,archive}=repo;
        if(pathname==='/repositories/'+id)return send(repo.status??200,{id,owner,full_name});
        const base='/repos/'+full_name+'/releases';
        const releaseId=id*100+Number(version.split('.')[2]),assetId=releaseId+50;
        if(pathname===base)return send(200,[
          {tag_name:'v9.0.0',draft:true,published_at:'today'},
          {tag_name:'v8.0.0',prerelease:true,published_at:'today'},
          {id:releaseId,tag_name:'v'+version,published_at:'today'}
        ]);
        if(pathname===base+'/'+releaseId+'/assets')return send(200,repo.absent?[]:[{
          id:assetId,state:'uploaded',name:'package.zip',size:repo.size??archive.size,digest:repo.checksum??'sha256:'+archive.sha256}]);
        if(pathname===base+'/assets/'+assetId)return await send(200,archive);
      }
      send(404);
    } catch(error) {
      state.failures.push(error.message);
      send(500);
    }
  });
  server.listen(0,'127.0.0.1');
  await once(server,'listening');
  config.endpoint='http://127.0.0.1:'+server.address().port;
  t.after(()=>{
    server.close();
    server.closeAllConnections();
    assert.deepEqual(state.failures,[]);
  });
  return state;
}
