import assert from 'node:assert/strict';
import test from 'node:test';
import {readFileSync,readdirSync} from 'node:fs';
import pin from '../verifier.json' with {type:'json'};

test('only the serialized protected publisher can use the five environment secrets',()=>{
  const read=file=>readFileSync('.github/'+file+'.yml','utf8');
  const workflows=readdirSync('.github/workflows').sort();
  assert.deepEqual(workflows,['discover.yml','pr-verify.yml','publish.yml']);
  const [discover,pr,publish]=workflows.map(file=>read('workflows/'+file.slice(0,-4)));
  const build=read('actions/verifier/action');
  for(const source of [pr,discover,publish,build]){
    assert.doesNotMatch(source,/pull_request_target|write-all|persist-credentials: true/);
    for(const [,action] of source.matchAll(/uses: (\S+)/g))
      assert.match(action,/^(?:actions\/(?:checkout|setup-node)@[0-9a-f]{40}|\.\/\.github\/actions\/verifier)$/);
    assert.equal(source.match(/uses: actions\/checkout/g).length,source.match(/persist-credentials: false/g).length);
  }
  for(const source of [pr,discover,build])assert.doesNotMatch(source,/secrets|R2_|MARKET_SIGNING/i);
  assert(build.includes('ref: '+pin.commit+'\n') && build.includes('repository: '+pin.repository+'\n'));
  assert(build.includes('test -f apps/ui/.nsh/tsconfig.json ||'));
  assert.match(build,/cargo build --locked -p reeflat-core --bin verifier/);
  assert.match(pr,/git diff --quiet .*':!src' ':!test'/);
  assert.doesNotMatch(pr,/:!registry/);
  assert(pr.includes("if: steps.scope.outputs.implementation == 'true'") && pr.includes('run: npm test'));
  assert(pr.includes("if: steps.scope.outputs.implementation != 'true'"));
  assert.match(pr,/pull_request:\n/);
  assert.match(pr,/pull_request\.base\.sha/);
  assert.match(pr,/node src\/main\.mjs review proposed/);
  for(const source of [pr,publish])assert.match(source,/permissions:\n  contents: read\n(?:jobs|concurrency):/);
  assert.match(discover,/permissions:\n  contents: write\n  pull-requests: write\nconcurrency:/);
  assert.match(discover,/gh pr create --base main/);
  assert.doesNotMatch(discover,/git push|gh pr merge|main.mjs publish/);
  assert.match(discover,/45\*86400/);
  for(const source of [discover,publish]){
    assert.match(source,/schedule:\n/);
    assert.match(source,/workflow_dispatch:\n/);
  }
  assert.match(publish,/github.ref == 'refs\/heads\/main' && github.ref_protected/);
  assert.match(publish,/environment: marketplace-publish\n/);
  assert.match(publish,/group: marketplace-publish\n  cancel-in-progress: false/);
  assert.match(publish,/R2_BUCKET: reeflat-market\n/);
  assert.deepEqual([...publish.matchAll(/secrets\.([A-Z_0-9]+)/g)].map(m=>m[1]),
    ['R2_ENDPOINT','R2_ACCESS_KEY_ID','R2_SECRET_ACCESS_KEY','MARKET_SIGNING_KEY','MARKET_SIGNING_KEY_ID']);
  assert.equal((publish.match(/secrets/gi)??[]).length,5);
});
