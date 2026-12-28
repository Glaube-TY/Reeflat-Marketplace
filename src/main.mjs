import assert from 'node:assert/strict';
import {readFileSync,mkdirSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {checkProposal,discover,github} from './github.mjs';
import {loadRegistry,reviewTree} from './registry.mjs';
import {store} from './store.mjs';
import {decode} from './trust.mjs';
import {publish} from './publish.mjs';

const [command,...args]=process.argv.slice(2);
const env=process.env;
const now=new Date().toISOString();
const api=github({token:env.GH_TOKEN});

if(command==='discover'){
  const folder=args[0];
  const {proposals,diagnostics}=await discover(api,loadRegistry(),now,args[1]);
  mkdirSync(folder);
  for(const row of proposals)writeFileSync(join(folder,row.key+'.json'),JSON.stringify(row,null,2)+'\n',{flag:'wx'});
  console.log(JSON.stringify({keys:proposals.map(row=>row.key),diagnostics}));
} else if(command==='review'){
  const [root,base]=args;
  const row=reviewTree(root,base,env.MARKET_MAINTAINER==='true');
  await checkProposal(api,row);
  console.log(JSON.stringify(row));
} else if(command==='publish'){
  assert(env.GITHUB_REF==='refs/heads/main' && env.GITHUB_REF_PROTECTED==='true','Protected main required');
  assert(args.every(arg=>['--initialize','--prune-dry-run'].includes(arg)));
  const storage=store({endpoint:env.R2_ENDPOINT,bucket:env.R2_BUCKET,accessKey:env.R2_ACCESS_KEY_ID,secret:env.R2_SECRET_ACCESS_KEY});
  const keys=decode(readFileSync('trust/keys.json'));
  const root=readFileSync('trust/root.txt','utf8').trim();
  const result=await publish({storage,api,rows:[...loadRegistry().values()],root,keys,
    keyId:env.MARKET_SIGNING_KEY_ID,pem:env.MARKET_SIGNING_KEY,now,
    dry:args.includes('--prune-dry-run'),bootstrap:args.includes('--initialize')});
  console.log(JSON.stringify({sequence:result.head.sequence,entries:result.snapshot.entries.map(({key,health})=>({key,health})),
    diagnostics:result.diagnostics,cleanup:result.cleanup}));
} else assert.fail('Expected discover, review or publish');
