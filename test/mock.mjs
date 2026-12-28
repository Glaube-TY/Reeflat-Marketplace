import {createServer} from 'node:http';
import {once} from 'node:events';
import {createHmac,randomBytes} from 'node:crypto';
import assert from 'node:assert/strict';
import {sha} from '../src/registry.mjs';
import {headPath} from '../src/trust.mjs';

function validateSignature(req,bytes,config) {
  const h=req.headers,date=h['x-amz-date'];
  assert.match(date,/^\d{8}T\d{6}Z$/);
  assert.equal(h['accept-encoding'],'identity');
  assert.equal(h['x-amz-content-sha256'],sha(bytes));
  const [path,query='']=req.url.split('?');
  assert.equal(query,query.split('&').sort().join('&'));
  const names=Object.keys(h).filter(k=>/^(?:host|if-match|if-none-match|x-amz-.+)$/.test(k)).sort();
  const canonical=[req.method,path,query,...names.map(k=>k+':'+h[k].trim()),'',names.join(';'),sha(bytes)].join('\n');
  const scope=[date.slice(0,8),'auto','s3','aws4_request'];
  const mac=(key,text)=>createHmac('sha256',key).update(text).digest();
  let key='AWS4'+config.secret;
  for(const part of scope)key=mac(key,part);
  const signature=mac(key,['AWS4-HMAC-SHA256',date,scope.join('/'),sha(canonical)].join('\n')).toString('hex');
  const expected='AWS4-HMAC-SHA256 Credential='+config.accessKey+'/'+scope.join('/')+', SignedHeaders='+names.join(';')+', Signature='+signature;
  return h.authorization===expected;
}

function listing(search,objects) {
  assert.equal(search.get('prefix'),'v1/');
  assert.equal(search.get('encoding-type'),'url');
  assert.equal(search.get('list-type'),'2');
  const offset=parseInt(search.get('continuation-token')??'0',10);
  const names=[...objects.keys()].filter(k=>k.startsWith('v1/')).sort();
  const entries=names.slice(offset,offset+4).map(key=>'<Contents><Key>'+encodeURIComponent(key)+'</Key></Contents>');
  const more=offset+4<names.length;
  const cursor=more?'<NextContinuationToken>'+(offset+4)+'+/=</NextContinuationToken>':'';
  return '<ListBucketResult><IsTruncated>'+more+'</IsTruncated>'+entries.join('')+cursor+'</ListBucketResult>';
}

export async function mock(t,samples) {
  const config={accessKey:randomBytes(12).toString('hex'),secret:randomBytes(24).toString('hex'),bucket:'reeflat-market',local:true};
  const repos=['plugin','theme'].map((kind,i)=>({id:i+1,kind,owner:{id:i+10},full_name:'demo/'+kind,
    version:'1.0.0',bytes:samples[kind].first}));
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
      res.end(Buffer.isBuffer(result)||typeof result==='string'?result:JSON.stringify(result));
    }
    try {
      if(pathname.startsWith('/reeflat-market')){
        const chunks=[];
        for await(const chunk of req)chunks.push(chunk);
        const bytes=Buffer.concat(chunks);
        if(!validateSignature(req,bytes,config))return send(403);
        const path=pathname.slice('/reeflat-market/'.length);
        const objects=state.objects;
        if(!path)return send(200,listing(searchParams,objects));
        const prior=objects.get(path);
        const etag=prior && '"'+sha(prior)+'"';
        if(method==='GET'||method==='HEAD'){
          if(!prior)return send(404);
          const reply=state.corrupt===path?Buffer.from('corrupt'):prior;
          return send(200,reply,state.weak?'W/'+etag:etag);
        }
        record.condition=headers['if-match']??headers['if-none-match'];
        if(state.conflict && path===headPath)return send(412);
        if(headers['if-match']?headers['if-match']!==etag:headers['if-none-match']!=='*'||prior)return send(412);
        if(method==='DELETE'){
          assert(prior);
          objects.delete(path);
          return send(204);
        }
        assert.equal(method,'PUT');
        objects.set(path,bytes);
        return send(200,'','"'+sha(bytes)+'"');
      }
      assert.equal(method,'GET');
      if(pathname==='/search/repositories'){
        const items=repos.filter(repo=>searchParams.get('q').startsWith('topic:reeflat-'+repo.kind+' ')).map(({id})=>({id}));
        return send(200,{items,total_count:items.length});
      }
      for(const repo of repos){
        const {id,owner,full_name,version,bytes}=repo;
        if(pathname==='/repositories/'+id)return send(repo.status??200,{id,owner,full_name});
        const base='/repos/'+full_name+'/releases';
        const releaseId=id*100+Number(version.split('.')[2]),assetId=releaseId+50;
        if(pathname===base)return send(200,[
          {tag_name:'v9.0.0',draft:true,published_at:'today'},
          {tag_name:'v8.0.0',prerelease:true,published_at:'today'},
          {id:releaseId,tag_name:'v'+version,published_at:'today'}
        ]);
        if(pathname===base+'/'+releaseId+'/assets')return send(200,repo.absent?[]:[{
          id:assetId,state:'uploaded',name:'package.zip',size:repo.size??bytes.length,digest:'sha256:'+sha(bytes)}]);
        if(pathname===base+'/assets/'+assetId)return send(200,bytes);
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
