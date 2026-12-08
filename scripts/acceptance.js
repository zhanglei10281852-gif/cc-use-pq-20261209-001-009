import assert from 'node:assert/strict';
import { join } from 'node:path';
import { cli, compile, prepare, rebuildCandidate, temporary } from './rehearsal.js';

await temporary(async root => {
  compile(root);
  const archive = join(root, 'archive');
  const findings = {};
  for (const mode of ['baseline', 'candidate', 'loss']) {
    const input = await prepare(root, mode);
    const saved = cli('analyze', input.manifest, archive);
    const again = cli('analyze', input.manifest, archive);
    assert.equal(saved.created, true);
    assert.deepEqual(again, { ...saved, created: false });
    findings[mode] = cli('show', archive, mode);
    const firstProbe = findings[mode].report.stages[0].episodes[0].evidence.required[0];
    const explanation = cli('explain', input.manifest, archive, mode, String(firstProbe.seq));
    assert.equal(explanation.events[0].attribution.status, 'attributed');
    assert.equal(explanation.events[0].attribution.symbols[0], 'provider_digest');
  }
  const improvement = cli('compare', archive, 'baseline', 'candidate');
  const missing = cli('compare', archive, 'candidate', 'loss');
  assert.equal(findings.baseline.report.verdict, 'violation');
  assert.equal(findings.candidate.report.verdict, 'pass');
  assert.equal(findings.loss.report.verdict, 'incomplete');
  assert.equal(improvement.stages.find(stage => stage.stage === 'worker/seal').disposition, 'resolved');
  assert.equal(missing.stages.find(stage => stage.stage === 'worker/seal').disposition, 'not-comparable');

  // 限定复验：自建程序连续执行两次，重放实际装载、探针与丢失状态
  const stalled = await prepare(root, 'loss', 'window-one');
  cli('analyze', stalled.manifest, archive);
  const patch = await prepare(root, 'recheck', 'window-two');
  const accepted = cli('recheck', archive, 'window-one', patch.manifest);
  assert.equal(accepted.outcome, 'accepted');
  assert.deepEqual(accepted.closed, ['worker/seal/message']);
  assert.equal(accepted.qualification, 'released');
  const repeated = cli('recheck', archive, 'window-one', patch.manifest);
  assert.equal(repeated.created, false);
  assert.deepEqual(repeated.closed, []);
  const review = cli('recheck-show', archive, 'window-one');
  assert.equal(review.qualification, 'released');
  assert.equal(review.items[0].coveredBy.length, 1);
  assert.equal(review.closures[0].original.run, 'window-one');
  assert.equal(review.closures[0].recheck.run, 'window-two');

  // 同名库在两次窗口之间换了构建：拒收并保留待核
  const stalledAgain = await prepare(root, 'loss', 'window-three');
  cli('analyze', stalledAgain.manifest, archive);
  rebuildCandidate(root);
  const rebuilt = await prepare(root, 'recheck', 'window-four');
  const rejected = cli('recheck', archive, 'window-three', rebuilt.manifest);
  assert.equal(rejected.outcome, 'rejected');
  assert.equal(rejected.reason, 'image-build-changed');
  const retained = cli('recheck-show', archive, 'window-three');
  assert.equal(retained.qualification, 'pending');
  assert.deepEqual(retained.open, ['worker/seal/message']);
  assert.equal(retained.submissions[0].reason, 'image-build-changed');

  console.log(JSON.stringify({
    runs: Object.fromEntries(Object.entries(findings).map(([name, data]) => [name, data.report.verdict])),
    improvedStage: 'worker/seal',
    verifiedProbeSymbol: 'provider_digest',
    recheck: {
      sameBuild: accepted.qualification,
      changedBuild: rejected.reason,
      retainedOpen: retained.open,
    },
  }, null, 2));
});
