import assert from 'node:assert/strict';
import {createHmac} from 'node:crypto';
import {request as https} from 'node:https';
import {request as http} from 'node:http';
import {sha} from './registry.mjs';

export const managed=/^(?:objects\/[0-9a-f]{64}\.zip|assets\/[0-9a-f]{64}\.(?:png|webp|jpe?g|md)|(?:snapshots|keysets)\/[0-9a-f]{64}\.json)$/;
const hmac=(key,text)=>createHmac('sha256',key).update(text).digest();
const escape=value=>encodeURIComponent(value).replace(/[!'()*]/g,ch=>'%'+ch.charCodeAt(0).toString(16).toUpperCase());
const strong=etag=>typeof etag==='string' && /^"[!#-~]+"$/.test(etag);

export function store({endpoint,bucket,accessKey,secret,local=false}) {
  assert(bucket==='reeflat-market','Invalid market bucket');
  const loopback=local && /^http:\/\/127\.0\.0\.1:\d+$/.test(endpoint);
  assert(loopback || /^https:\/\/[a-f0-9]{32}\.r2\.cloudflarestorage\.com\/?$/.test(endpoint),'Invalid store endpoint');
  assert(accessKey && secret,'Missing store credentials');
  const url=new URL(endpoint);
  async function send(method,key,bytes=Buffer.alloc(0),condition={},query='') {
    assert(query ? method==='GET' && key==='' : typeof key==='string' && (key==='keys.json' || key==='head.json' || managed.test(key)),'Invalid path');
    const path='/'+bucket+(key?'/'+key:'');
    const timestamp=new Date().toISOString().replace(/[-:]|\.\d+/g,'');
    const date=timestamp.slice(0,8),scope=date+'/auto/s3/aws4_request';
    const hash=sha(bytes);
    const headers={host:url.host,'x-amz-date':timestamp,'x-amz-content-sha256':hash,...condition};
    const names=Object.keys(headers).sort();
    const canonical=names.map(k=>k+':'+headers[k]+'\n').join('');
    const signed=names.join(';');
    const request=[method,path,query,canonical,signed,hash].join('\n');
    const toSign=['AWS4-HMAC-SHA256',timestamp,scope,sha(request)].join('\n');
    const keyBytes=[date,'auto','s3','aws4_request'].reduce(hmac,'AWS4'+secret);
    headers.authorization='AWS4-HMAC-SHA256 Credential='+accessKey+'/'+scope+', SignedHeaders='+signed+', Signature='+hmac(keyBytes,toSign).toString('hex');
    headers['accept-encoding']='identity';
    if(method==='PUT')headers['content-length']=bytes.length;
    const response=await new Promise((resolve,reject)=>{
      const req=(loopback?http:https)(url,{method,path:path+(query?'?'+query:''),headers,signal:AbortSignal.timeout(30000)},resolve);
      req.on('error',reject);
      req.end(bytes);
    });
    const chunks=[];
    let size=0;
    for await(const chunk of response){
      size+=chunk.length;
      assert(size<=16*1024*1024,'Response too large');
      chunks.push(chunk);
    }
    const status=response.statusCode;
    if(status===404 && (method==='GET'||method==='HEAD') && key)return null;
    if(![200,204].includes(status))throw Object.assign(Error('Store '+method+' failed: '+status),{status});
    assert(!response.headers['content-encoding'] || response.headers['content-encoding']==='identity');
    const etag=response.headers.etag;
    if(key && method!=='DELETE')assert(strong(etag),'Strong ETag required');
    return {bytes:Buffer.concat(chunks),etag};
  }
  return {
    get:key=>send('GET',key),
    head:key=>send('HEAD',key),
    put(key,bytes,etag=null) {
      assert(etag===null||strong(etag));
      return send('PUT',key,bytes,etag?{'if-match':etag}:{'if-none-match':'*'});
    },
    remove(key,etag) {
      assert(strong(etag) && managed.test(key));
      return send('DELETE',key,undefined,{'if-match':etag});
    },
    async list() {
      const paths=new Set(),seen=new Set();
      let token='';
      do{
        assert(seen.size<10000 && !seen.has(token),'List cursor loop');
        seen.add(token);
        const query=(token?'continuation-token='+escape(token)+'&':'')+'encoding-type=url&list-type=2';
        const xml=(await send('GET','',undefined,{},query)).bytes.toString('utf8');
        assert(xml.includes('<ListBucketResult') && !xml.includes('<!') && /<IsTruncated>(true|false)<\/IsTruncated>/.test(xml));
        for(const [,raw] of xml.matchAll(/<Key>([^<]+)<\/Key>/g))paths.add(decodeURIComponent(raw));
        if(!xml.includes('<IsTruncated>true</IsTruncated>'))break;
        token=xml.match(/<NextContinuationToken>([^<]+)<\/NextContinuationToken>/)?.[1].replaceAll('&amp;','&');
        assert(token,'Missing list cursor');
      }while(token);
      return [...paths].sort();
    }
  };
}
