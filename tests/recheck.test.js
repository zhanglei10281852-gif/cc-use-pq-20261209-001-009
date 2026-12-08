import assert from 'node:assert/strict';
import { test } from 'node:test';
import { readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { cli, collect, compile, prepare, rebuildCandidate, temporary } from '../scripts/rehearsal.js';
import { submitRecheck } from '../src/dossier/recheck.js';

test('same-build recheck closes the lost-probe gap and repeated handovers add no coverage', async () => {
  await temporary(async root => {
    compile(root);
    const archive = join(root, 'archive');
    const original = await prepare(root, 'loss', 'window-one');
    cli('analyze', original.manifest, archive);
    const fix = await prepare(root, 'recheck', 'window-two');
    const results = await Promise.all(Array.from({ length: 6 }, () => submitRecheck(archive, 'window-one', fix.manifest)));
    assert.equal(results.filter(item => item.created).length, 1);
    for (const result of results) {
      assert.equal(result.outcome, 'accepted');
      assert.equal(result.qualification, 'released');
    }
    assert.deepEqual(results.find(item => item.created).closed, ['worker/seal/message']);
    const again = cli('recheck', archive, 'window-one', fix.manifest);
    assert.equal(again.created, false);
    assert.equal(again.outcome, 'accepted');
    assert.deepEqual(again.closed, []);
    const review = cli('recheck-show', archive, 'window-one');
    assert.equal(review.original.verdict, 'incomplete');
    assert.equal(review.qualification, 'released');
    assert.deepEqual(review.open, []);
    const item = review.items.find(entry => entry.key === 'worker/seal/message');
    assert.equal(item.status, 'closed');
    assert.deepEqual(item.originalReasons, ['loss-maps', 'mapping-loss']);
    assert.equal(item.coveredBy.length, 1);
    assert.equal(item.coveredBy[0].run, 'window-two');
    assert.equal(review.closures.length, 1);
    assert.equal(review.closures[0].item, 'worker/seal/message');
    assert.equal(review.closures[0].original.run, 'window-one');
    assert.equal(review.closures[0].original.digest, review.original.digest);
    assert.equal(review.closures[0].recheck.run, 'window-two');
    assert.notEqual(review.closures[0].original.digest, review.closures[0].recheck.digest);
    const submission = review.submissions.find(row => row.recheck.run === 'window-two');
    assert.equal(submission.outcome, 'accepted');
    assert.deepEqual(submission.covered, ['worker/seal/message']);
    assert.equal(submission.evidence[0].verdict, 'pass');
  });
});

test('a rebuilt same-named library keeps the gap pending with a visible rejection', async () => {
  await temporary(async root => {
    compile(root);
    const archive = join(root, 'archive');
    const original = await prepare(root, 'loss', 'window-one');
    cli('analyze', original.manifest, archive);
    rebuildCandidate(root);
    const fix = await prepare(root, 'recheck', 'window-two');
    const rejected = cli('recheck', archive, 'window-one', fix.manifest);
    assert.equal(rejected.outcome, 'rejected');
    assert.equal(rejected.reason, 'image-build-changed');
    assert.equal(rejected.detail[0].role, 'candidate');
    assert.notEqual(rejected.detail[0].recheck[0], rejected.detail[0].original[0]);
    assert.deepEqual(rejected.closed, []);
    assert.equal(rejected.qualification, 'pending');
    const review = cli('recheck-show', archive, 'window-one');
    assert.equal(review.qualification, 'pending');
    assert.deepEqual(review.open, ['worker/seal/message']);
    assert.deepEqual(review.closures, []);
    assert.equal(review.submissions.length, 1);
    assert.equal(review.submissions[0].outcome, 'rejected');
    assert.equal(review.submissions[0].reason, 'image-build-changed');
    const again = cli('recheck', archive, 'window-one', fix.manifest);
    assert.equal(again.created, false);
    assert.equal(again.reason, 'image-build-changed');
    assert.equal(cli('recheck-show', archive, 'window-one').submissions.length, 1);
  });
});

test('rechecks that lose probes, miss the conditions or contradict the case stay pending', async () => {
  await temporary(async root => {
    compile(root);
    const archive = join(root, 'archive');
    const original = await prepare(root, 'loss', 'window-one');
    cli('analyze', original.manifest, archive);

    const losing = await prepare(root, 'recheck-loss', 'fix-loss');
    const lost = cli('recheck', archive, 'window-one', losing.manifest);
    assert.equal(lost.outcome, 'accepted');
    assert.deepEqual(lost.covered, []);
    assert.deepEqual(lost.closed, []);
    assert.equal(lost.qualification, 'pending');

    const stray = await prepare(root, 'recheck-stray', 'fix-stray');
    const misplaced = cli('recheck', archive, 'window-one', stray.manifest);
    assert.equal(misplaced.outcome, 'rejected');
    assert.equal(misplaced.reason, 'requests-out-of-scope');
    assert.deepEqual(misplaced.detail.needed, ['worker/seal']);
    assert.deepEqual(misplaced.detail.observed, []);

    const sameRun = await collect(root, 'recheck', 'window-one');
    const sameBundle = cli('assemble', sameRun.session, join(root, 'same-run-bundle'));
    const notIndependent = cli('recheck', archive, 'window-one', sameBundle.manifest);
    assert.equal(notIndependent.outcome, 'rejected');
    assert.equal(notIndependent.reason, 'recheck-run-not-independent');

    const wrongRules = await prepare(root, 'recheck', 'fix-policy');
    const manifest = JSON.parse(await readFile(wrongRules.manifest, 'utf8'));
    manifest.policy = { ...manifest.policy, id: 'other-rules' };
    await writeFile(wrongRules.manifest, JSON.stringify(manifest));
    const policy = cli('recheck', archive, 'window-one', wrongRules.manifest);
    assert.equal(policy.outcome, 'rejected');
    assert.equal(policy.reason, 'policy-mismatch');

    const conflict = await collect(root, 'recheck-loss', 'fix-policy');
    const altered = cli('assemble', conflict.session, join(root, 'conflict-bundle'));
    assert.throws(() => cli('recheck', archive, 'window-one', altered.manifest), /复验编号已登记其他内容/);

    const review = cli('recheck-show', archive, 'window-one');
    assert.equal(review.qualification, 'pending');
    assert.deepEqual(review.open, ['worker/seal/message']);
    assert.deepEqual(review.submissions.map(row => row.recheck.run), ['fix-loss', 'fix-stray', 'window-one', 'fix-policy']);
    assert.equal(review.submissions[0].outcome, 'accepted');
    assert.equal(review.submissions[0].evidence[0].verdict, 'incomplete');

    const clean = await prepare(root, 'candidate', 'clean-run');
    cli('analyze', clean.manifest, archive);
    const needless = await prepare(root, 'recheck', 'fix-needless');
    const noPending = cli('recheck', archive, 'clean-run', needless.manifest);
    assert.equal(noPending.outcome, 'rejected');
    assert.equal(noPending.reason, 'no-pending-items');
    assert.equal(cli('recheck-show', archive, 'clean-run').qualification, 'released');

    const dropped = await prepare(root, 'loss', 'window-five');
    const trimmed = JSON.parse(await readFile(dropped.manifest, 'utf8'));
    trimmed.artifacts = trimmed.artifacts.filter(item => item.role === 'legacy');
    await writeFile(dropped.manifest, JSON.stringify(trimmed));
    cli('analyze', dropped.manifest, archive);
    const relief = await prepare(root, 'recheck', 'window-six');
    const unregistered = cli('recheck', archive, 'window-five', relief.manifest);
    assert.equal(unregistered.outcome, 'accepted');
    assert.deepEqual(unregistered.closed, []);
    assert.equal(unregistered.qualification, 'pending');

    const ledger = join(archive, 'window-one.recheck.json');
    const stored = JSON.parse(await readFile(ledger, 'utf8'));
    stored.ledger.submissions[0].recheckRun = 'forged';
    await writeFile(ledger, JSON.stringify(stored));
    assert.throws(() => cli('recheck-show', archive, 'window-one'), /复验记录摘要不符/);
  });
});

test('partial rechecks accumulate per request while overlapping ones sign off nothing extra', async () => {
  await temporary(async root => {
    compile(root);
    const archive = join(root, 'archive');
    const original = await prepare(root, 'loss-both', 'window-one');
    cli('analyze', original.manifest, archive);
    const initial = cli('recheck-show', archive, 'window-one');
    assert.deepEqual(initial.open.sort(), ['worker/negotiate/handshake', 'worker/seal/message']);

    const first = await prepare(root, 'recheck', 'fix-a');
    const one = cli('recheck', archive, 'window-one', first.manifest);
    assert.equal(one.outcome, 'accepted');
    assert.deepEqual(one.closed, ['worker/seal/message']);
    assert.equal(one.qualification, 'pending');
    assert.deepEqual(one.open, ['worker/negotiate/handshake']);

    const second = await prepare(root, 'recheck', 'fix-b');
    const two = cli('recheck', archive, 'window-one', second.manifest);
    assert.equal(two.outcome, 'accepted');
    assert.deepEqual(two.closed, []);
    assert.equal(two.qualification, 'pending');
    const midway = cli('recheck-show', archive, 'window-one');
    const message = midway.items.find(item => item.key === 'worker/seal/message');
    const handshake = midway.items.find(item => item.key === 'worker/negotiate/handshake');
    assert.equal(message.status, 'closed');
    assert.deepEqual(message.coveredBy.map(row => row.run), ['fix-a', 'fix-b']);
    assert.equal(handshake.status, 'pending');
    assert.equal(midway.closures.length, 1);

    const third = await prepare(root, 'recheck-negotiate', 'fix-c');
    const three = cli('recheck', archive, 'window-one', third.manifest);
    assert.equal(three.outcome, 'accepted');
    assert.deepEqual(three.closed, ['worker/negotiate/handshake']);
    assert.equal(three.qualification, 'released');
    assert.deepEqual(three.open, []);
    const done = cli('recheck-show', archive, 'window-one');
    assert.equal(done.closures.length, 2);
    assert.deepEqual(done.closures.map(row => row.recheck.run), ['fix-a', 'fix-c']);
  });
});

test('confirmed violations stay facts of the original drill while supplemented items close', async () => {
  await temporary(async root => {
    compile(root);
    const archive = join(root, 'archive');
    const original = await prepare(root, 'mixed', 'window-one');
    cli('analyze', original.manifest, archive);
    const before = cli('recheck-show', archive, 'window-one');
    assert.equal(before.original.verdict, 'violation');
    assert.equal(before.qualification, 'pending');
    assert.deepEqual(before.open, ['worker/negotiate/handshake']);
    assert.deepEqual(before.upheld.map(item => item.key), ['worker/seal/message']);
    assert.ok(before.upheld[0].reasons.includes('forbidden-path-observed'));

    const sealOnly = await prepare(root, 'recheck', 'fix-seal');
    const untouchable = cli('recheck', archive, 'window-one', sealOnly.manifest);
    assert.equal(untouchable.outcome, 'rejected');
    assert.equal(untouchable.reason, 'requests-out-of-scope');
    assert.deepEqual(untouchable.detail.needed, ['worker/negotiate']);

    const fix = await prepare(root, 'recheck-negotiate', 'window-two');
    const result = cli('recheck', archive, 'window-one', fix.manifest);
    assert.equal(result.outcome, 'accepted');
    assert.deepEqual(result.closed, ['worker/negotiate/handshake']);
    assert.equal(result.qualification, 'violation-upheld');
    const review = cli('recheck-show', archive, 'window-one');
    assert.equal(review.qualification, 'violation-upheld');
    assert.deepEqual(review.open, []);
    assert.deepEqual(review.upheld.map(item => item.key), ['worker/seal/message']);
    assert.equal(review.items.length, 1);
    assert.equal(review.items[0].status, 'closed');
  });
});
