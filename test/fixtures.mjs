import {execFileSync} from 'node:child_process';
import {readFileSync,mkdtempSync,writeFileSync,appendFileSync,renameSync,rmSync,createReadStream} from 'node:fs';
import {receive} from '../src/transfer.mjs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import assert from 'node:assert/strict';
import pin from '../verifier.json' with {type:'json'};
import {inspect,matchSource,displayFiles} from '../src/verifier.mjs';

export function author(t) {
  const source=process.env.REEFLAT_SOURCE;
  assert(source);
  assert.equal(execFileSync('git',['rev-parse','HEAD'],{cwd:source,encoding:'utf8'}).trim(),pin.commit);
  const root=mkdtempSync(join(tmpdir(),'samples-'));
  t.after(()=>rmSync(root,{recursive:true,force:true}));
  const sdk=join(root,'sdk');
  const node=(args,cwd=root)=>execFileSync(process.execPath,args,{cwd,windowsHide:true});
  node([join(source,'sdk/public/build.mjs'),sdk]);
  return kind=>{
    const dir=join(root,kind), cli=join(sdk,kind,'cli.mjs');
    node([cli,'init',dir]);
    const file=join(dir,'plugin.json'),manifest=JSON.parse(readFileSync(file));
    return {dir,file,manifest,pack:()=>node([cli,'pack'],dir)};
  };
}

export async function packages(t) {
  const init=author(t);
  const samples={originals:[]};
  for(const kind of ['plugin','theme']){
    const project=init(kind);
    const {dir,file,manifest}=project;
    async function pack(version,repo){
      manifest.version=version;
      if(repo)manifest.url='https://github.com/'+repo;
      writeFileSync(file,JSON.stringify(manifest,null,2)+'\n');
      project.pack();
      const path=join(dir,(repo?'demo-':'')+version+'.zip');
      renameSync(join(dir,'package.zip'),path);
      return {...await receive(createReadStream(path)),path};
    }
    let previous;
    for(const version of ['1.0.0','1.0.1']){
      const archive=await pack(version);
      const report=await inspect(archive.path,previous);
      matchSource(report,{repository:pin.repository,kind,key:'sample-'+kind},{version});
      const {display}=await displayFiles(archive.path,report);
      samples.originals.push({kind,version,sha256:report.packageSha256,display:Object.keys(display)});
      previous=archive.path;
    }
    const first=await pack('1.0.0','demo/'+kind);
    appendFileSync(join(dir,'README.md'),'\nVersion 1.0.1\n');
    const next=await pack('1.0.1',kind==='theme'?'demo/theme':'demo/renamed');
    samples[kind]={first,next};
    if(kind==='plugin'){
      manifest.dataSchemaVersion=2;
      samples.breaking=await pack('1.0.2');
      assert.equal((await inspect(samples.breaking.path)).version,'1.0.2');
      await assert.rejects(()=>inspect(samples.breaking.path,next.path));
    }
  }
  return samples;
}
