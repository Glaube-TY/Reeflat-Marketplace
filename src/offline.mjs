import assert from 'node:assert/strict';
import {readFileSync,writeFileSync,mkdirSync,createReadStream} from 'node:fs';
import {bounded,metadataLimit,responseLimit} from './transfer.mjs';
import {join} from 'node:path';
import {keyPair,signed,encode,checkKeys,verifyChain} from './trust.mjs';

const [command,folder,...args]=process.argv.slice(2);
const read=name=>readFileSync(join(folder,name),'utf8').trim();
const write=(name,bytes)=>writeFileSync(join(folder,name),bytes,{flag:'wx',mode:0o600});

if(command==='generate'){
  mkdirSync(folder,{mode:0o700});
  const pair=keyPair();
  write('private.pem',pair.privateKey);
  write('public.txt',pair.publicKey);
} else if(command==='delegate'){
  const [policy,destination]=args;
  const payload=JSON.parse(readFileSync(policy));
  const keys=signed('root',payload,read('private.pem'));
  checkKeys(keys,read('public.txt'));
  writeFileSync(destination,encode(keys),{flag:'wx'});
} else if(command==='verify'){
  const [rootFile,floorFile]=args;
  const floor=floorFile?JSON.parse(await bounded(createReadStream(floorFile),metadataLimit)):{};
  const root=await bounded(createReadStream(rootFile),1024);
  const {floor:next,verified}=await verifyChain(root.toString('utf8').trim(),
    path=>{
      const stream=createReadStream(join(folder,path));
      return path.startsWith('objects/')?stream:bounded(stream,responseLimit(path));
    },new Date().toISOString(),floor);
  console.log(JSON.stringify({floor:next,objects:verified.size}));
} else assert.fail('Expected generate, delegate or verify');
