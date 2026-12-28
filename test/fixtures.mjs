import {execFileSync} from 'node:child_process';
import {readFileSync,mkdtempSync,writeFileSync,appendFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import assert from 'node:assert/strict';
import pin from '../verifier.json' with {type:'json'};
import {inspect,matchSource,displayFiles} from '../src/verifier.mjs';

export function packages() {
  const source=process.env.REEFLAT_SOURCE;
  assert(source);
  assert.equal(execFileSync('git',['rev-parse','HEAD'],{cwd:source,encoding:'utf8'}).trim(),pin.commit);
  const root=mkdtempSync(join(tmpdir(),'samples-'));
  const sdk=join(root,'sdk');
  const node=(args,cwd=root)=>execFileSync(process.execPath,args,{cwd,windowsHide:true});
  node([join(source,'sdk/public/build.mjs'),sdk]);
  const samples={originals:[]};
  for(const kind of ['plugin','theme']){
    const dir=join(root,kind), cli=join(sdk,kind,'cli.mjs');
    node([cli,'init',dir]);
    const file=join(dir,'plugin.json'),manifest=JSON.parse(readFileSync(file));
    function pack(version,repo){
      manifest.version=version;
      if(repo)manifest.url='https://github.com/'+repo;
      writeFileSync(file,JSON.stringify(manifest,null,2)+'\n');
      node([cli,'pack'],dir);
      return readFileSync(join(dir,'package.zip'));
    }
    let previous;
    for(const version of ['1.0.0','1.0.1']){
      const bytes=pack(version);
      const report=inspect(bytes,previous);
      matchSource(report,{repository:pin.repository,kind,key:'sample-'+kind},{version});
      const {display}=displayFiles(bytes,report);
      samples.originals.push({kind,version,sha256:report.packageSha256,display:Object.keys(display)});
      previous=bytes;
    }
    const first=pack('1.0.0','demo/'+kind);
    appendFileSync(join(dir,'README.md'),'\nVersion 1.0.1\n');
    const next=pack('1.0.1',kind==='theme'?'demo/theme':'demo/renamed');
    samples[kind]={first,next};
    if(kind==='plugin'){
      manifest.dataSchemaVersion=2;
      samples.breaking=pack('1.0.2');
      assert.equal(inspect(samples.breaking).version,'1.0.2');
      assert.throws(()=>inspect(samples.breaking,next));
    }
  }
  return samples;
}
