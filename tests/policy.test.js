import assert from 'node:assert/strict';
import { test } from 'node:test';
import { AuditPolicy } from '../src/audit/policy.js';
import { Coverage } from '../src/audit/coverage.js';
import { canonical } from '../src/contracts.js';
import { compareReports } from '../src/dossier/compare.js';
import { verifyReport } from '../src/dossier/archive.js';

function config() {
  return {
    id: 'business-rules',
    stages: [
      {
        process: 'api', phase: 'protect', episodes: 2, minimum: 2,
        required: [{ role: 'candidate', symbol: 'sign' }, { role: 'candidate', symbol: 'wrap' }],
        forbidden: [{ role: 'legacy', symbol: 'sign' }],
        context: [{ role: 'candidate', symbol: 'trace_hook' }],
      },
      {
        process: 'batch', phase: 'protect', episodes: 1, minimum: 1,
        required: [{ role: 'legacy', symbol: 'sign' }],
        forbidden: [],
        context: [],
      },
    ],
  };
}

function runner(policy = new AuditPolicy(config())) {
  const coverage = new Coverage(policy);
  let seq = 1;
  const api = { key: '6.1', role: 'api' };
  const batch = { key: '7.1', role: 'batch' };
  function send(kind, data = {}, process = api, attribution) {
    return coverage.observe({ kind, seq: seq++, ...data }, process, attribution);
  }
  const open = (process, episode) => send('phase-enter', { phase: 'protect', episode, tid: 55 }, process);
  const close = (process, episode) => send('phase-leave', { episode, tid: 55 }, process);
  function probe(process, role, symbols) {
    return send('probe', { tid: 55, pc: 1024n }, process, {
      status: 'attributed', symbols, role, image: 'abcdef0123', mapId: 'code', virtual: '11', fileOffset: '22',
    });
  }
  send('process-open', {}, api);
  send('process-open', {}, batch);
  return {
    api, batch, send, open, close, probe,
    finish() {
      send('process-close', {}, api);
      send('process-close', {}, batch);
      return coverage.report([]);
    },
  };
}

test('policy identity binds meanings independently of JSON object key order', () => {
  const first = config();
  const reordered = { stages: first.stages, id: first.id };
  assert.equal(canonical(first), canonical(reordered));
  assert.deepEqual(new AuditPolicy(first).identity(), new AuditPolicy(reordered).identity());
  assert.notEqual(new AuditPolicy(config()).identity().sha256, new AuditPolicy({ ...reordered, id: 'another' }).identity().sha256);
  assert.equal(new AuditPolicy(first).match('api', 'protect').minimum, 2);
  assert.equal(new AuditPolicy(first).match('batch', 'protect').required[0].role, 'legacy');
  assert.equal(new AuditPolicy(first).match('api', 'other'), undefined);
});

test('a path cannot be both required and forbidden in the same phase', () => {
  const policy = config();
  policy.stages[0].forbidden.push(policy.stages[0].required[0]);
  assert.throws(() => new AuditPolicy(policy), /阶段路径 重复/);
  const repeated = config();
  repeated.stages.push(repeated.stages[0]);
  assert.throws(() => new AuditPolicy(repeated), /覆盖阶段 重复/);
  const empty = config();
  empty.stages[0].required = [];
  assert.throws(() => new AuditPolicy(empty), /预期路径 条目数/);
});

test('aliases aligned in meaning count as one probe and mixed meanings stay unresolved', () => {
  const rehearsal = runner();
  rehearsal.open(rehearsal.api, 'a');
  const aligned = rehearsal.probe(rehearsal.api, 'candidate', ['sign', 'wrap']);
  const mixed = rehearsal.probe(rehearsal.api, 'candidate', ['sign', 'trace_hook']);
  rehearsal.close(rehearsal.api, 'a');
  const result = rehearsal.finish();
  assert.equal(aligned.category, 'required');
  assert.equal(mixed.category, 'ambiguous-symbol');
  const api = result.stages[0];
  assert.equal(api.episodes[0].counts.required, 1);
  assert.equal(api.episodes[0].verdict, 'incomplete');
  assert.deepEqual(api.episodes[0].reasons, ['ambiguous-symbol']);
  assert.equal(api.observedEpisodes, 1);
  assert.equal(result.stages[1].observedEpisodes, 0);
});

test('multiple runs and desired execution counts are independent coverage obligations', () => {
  const rehearsal = runner();
  rehearsal.open(rehearsal.api, 'first');
  rehearsal.probe(rehearsal.api, 'candidate', ['sign']);
  rehearsal.probe(rehearsal.api, 'candidate', ['wrap']);
  rehearsal.close(rehearsal.api, 'first');
  rehearsal.open(rehearsal.api, 'second');
  rehearsal.probe(rehearsal.api, 'candidate', ['sign']);
  rehearsal.probe(rehearsal.api, 'candidate', ['trace_hook']);
  rehearsal.close(rehearsal.api, 'second');
  rehearsal.open(rehearsal.batch, 'single');
  rehearsal.probe(rehearsal.batch, 'legacy', ['sign']);
  rehearsal.close(rehearsal.batch, 'single');
  const result = rehearsal.finish();
  assert.equal(result.stages[0].observedEpisodes, 2);
  assert.equal(result.stages[0].episodes[0].verdict, 'pass');
  assert.equal(result.stages[0].episodes[1].verdict, 'violation');
  assert.equal(result.stages[0].episodes[1].counts.context, 1);
  assert.equal(result.stages[1].verdict, 'pass');
  assert.equal(result.verdict, 'violation');
});

test('bounded examples leave the full witness set available for comparisons', () => {
  function sample(run, includeWrap) {
    const rehearsal = runner();
    rehearsal.open(rehearsal.api, 'a');
    for (let index = 0; index < 24; index += 1) {
      rehearsal.probe(rehearsal.api, 'candidate', ['sign']);
    }
    if (includeWrap) {
      rehearsal.probe(rehearsal.api, 'candidate', ['wrap']);
    }
    rehearsal.close(rehearsal.api, 'a');
    return {
      digest: run,
      report: {
        run, capture: { machine: 'x86_64', clock: 'monotonic-ns' },
        policy: new AuditPolicy(config()).identity(),
        ...rehearsal.finish(),
      },
    };
  }
  const before = sample('before', false);
  const after = sample('after', true);
  const stage = after.report.stages[0];
  assert.equal(stage.episodes[0].counts.required, 25);
  assert.equal(stage.episodes[0].evidence.required.length, 20);
  assert.deepEqual(stage.witnesses.map(item => item.symbol), ['sign', 'wrap']);
  const delta = compareReports(before, after).stages.find(item => item.stage === 'api/protect');
  assert.deepEqual(delta.newWitnesses, [{ role: 'candidate', symbol: 'wrap', category: 'required' }]);
  assert.equal(delta.disposition, 'not-comparable');
  assert.equal(delta.episodesAfter, 1);
});

test('archived reports are rejected when structure and self-declared identity disagree', () => {
  const blank = {
    schema: 1, digest: 'a'.repeat(64),
    report: { schema: 1, run: 'legit', capture: {}, images: [], policy: {} },
  };
  assert.throws(() => verifyReport(blank, 'legit'), /缺少字段 verdict/);
  assert.throws(() => verifyReport({ ...blank, schema: 7 }, 'legit'), /归档信封版本无效/);
  assert.throws(() => verifyReport({ ...blank, digest: 'ff' }, 'legit'), /SHA-256/);
  assert.throws(() => verifyReport({ ...blank, discarded: 'x' }, 'legit'), /未知字段 discarded/);
});
