import assert from 'node:assert/strict';
import { join } from 'node:path';
import { cli, compile, prepare, temporary } from './rehearsal.js';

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
  console.log(JSON.stringify({
    runs: Object.fromEntries(Object.entries(findings).map(([name, data]) => [name, data.report.verdict])),
    improvedStage: 'worker/seal',
    verifiedProbeSymbol: 'provider_digest',
  }, null, 2));
});
