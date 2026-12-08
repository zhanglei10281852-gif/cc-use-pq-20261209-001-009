import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createHash } from 'node:crypto';
import { AuditPolicy } from '../src/audit/policy.js';
import { Coverage } from '../src/audit/coverage.js';
import { unpackMarkers } from '../src/capture/markers.js';
import { readTrace } from '../src/capture/stream.js';
import { ProcessEpisodes } from '../src/runtime/address-space.js';

const identity = '1234567890abcdef';
const head = { kind: 'header', version: 1, run: 'test-case', machine: 'x86_64', clock: 'monotonic-ns', pageSize: 4096 };

function bytes(rows, patch = {}) {
  const entries = [head, ...rows.map((row, index) => ({
    pid: 4, seq: index + 1, ns: (index + 1).toString(16), ...row,
  }))];
  const body = Buffer.from(entries.map(item => JSON.stringify(item) + '\n').join(''));
  const checksum = createHash('sha256').update(body).digest('hex');
  const seal = JSON.stringify({ kind: 'seal', events: rows.length, sha256: checksum, ...patch });
  return Buffer.concat([body, Buffer.from(seal + '\n')]);
}

const start = { kind: 'process-open', process: 'worker' };
const stop = { kind: 'process-close' };
const enter = { kind: 'phase-enter', phase: 'seal', tid: 4, episode: 'request' };
const leave = { kind: 'phase-leave', tid: 4, episode: 'request' };
const hit = { kind: 'probe', tid: 4, pc: '7f0000001040' };

function replay(rows) {
  const processes = new ProcessEpisodes();
  const policy = new AuditPolicy({
    id: 'test-rules',
    stages: [{
      process: 'worker', phase: 'seal', episodes: 1, minimum: 1,
      required: [{ role: 'candidate', symbol: 'provider_digest' }],
      forbidden: [{ role: 'legacy', symbol: 'provider_digest' }],
      context: [{ role: 'shim', symbol: 'notify' }],
    }],
  });
  const coverage = new Coverage(policy);
  const attributed = [];
  for (const event of readTrace(bytes(rows)).events) {
    const { instance, attribution } = processes.observe(event);
    const resolution = attribution?.status === 'mapped'
      ? {
          ...attribution,
          status: 'attributed',
          role: attribution.image === identity ? 'candidate' : 'legacy',
          symbols: ['provider_digest'],
        }
      : attribution;
    coverage.observe(event, instance, resolution);
    if (attribution) {
      attributed.push({ instance: instance.key, ...attribution });
    }
  }
  const result = coverage.report(processes.openInstances());
  return { ...result, attributed, episodes: result.stages[0].episodes };
}

function mapping(id, startAddress = '7f0000001000', end = '7f0000002000', image = identity) {
  return { id, start: startAddress, end, offset: '3000', image };
}

test('normalization preserves exact 64-bit addresses and permits equal monotonic ticks', () => {
  const data = readTrace(bytes([
    { ...start, ns: 'fffffffffffffff0' },
    { kind: 'probe', tid: 4, pc: 'ffffffffffffffff', ns: 'fffffffffffffff0' },
  ]));
  assert.equal(data.header.run, 'test-case');
  assert.equal(data.events[1].pc, 0xffffffffffffffffn);
  assert.equal(data.events[0].ns, data.events[1].ns);
  assert.match(data.traceDigest, /^[a-f0-9]{64}$/);
});

test('seal count, exact bytes and terminal position are validated independently', () => {
  const valid = bytes([start]);
  assert.throws(() => readTrace(bytes([start], { events: 0 })), /封存校验/);
  assert.throws(() => readTrace(bytes([start], { sha256: 'f'.repeat(64) })), /封存校验/);
  assert.throws(() => readTrace(Buffer.concat([valid, Buffer.from('{}\n')])), /封存记录后/);
  assert.throws(() => readTrace(valid.subarray(0, -1)), /末行不完整/);
  const lines = valid.toString().split('\n');
  assert.throws(() => readTrace(Buffer.from(lines.slice(0, 2).join('\n') + '\n')), /缺少封存/);
  assert.throws(() => readTrace(Buffer.from(valid.toString().replace('worker', 'helper'))), /封存校验/);
});

test('record decode rejects forged order, malformed coordinates and conflicting vocabulary', () => {
  assert.throws(() => readTrace(bytes([start, { ...hit, seq: 1 }])), /序号不连续/);
  assert.throws(() => readTrace(bytes([start, { ...hit, ns: '0' }])), /时钟回退/);
  assert.throws(() => readTrace(bytes([start, { ...hit, pc: '0x100' }])), /规范十六进制/);
  assert.throws(() => readTrace(bytes([start, { ...hit, tid: 0 }])), /线程号/);
  assert.throws(() => readTrace(bytes([start, { ...hit, unexpected: true }])), /未知字段/);
  assert.throws(() => readTrace(bytes([start, { kind: 'map', map: mapping('map', '1') }])), /按页对齐/);
  assert.throws(() => readTrace(bytes([start, { kind: 'loss', lost: 3, scope: 'offsets' }])), /丢失范围/);
});

test('a mapping unload and reload switches attribution even when the virtual range is reused', () => {
  const oldImage = '456789abcdef1234';
  const result = replay([
    start, { kind: 'map', map: mapping('previous', undefined, undefined, oldImage) },
    enter, hit, leave,
    { kind: 'unmap', id: 'previous' },
    { kind: 'map', map: mapping('replacement') },
    { ...enter, episode: 'next' }, hit, { ...leave, episode: 'next' },
    stop,
  ]);
  assert.equal(result.attributed[0].image, oldImage);
  assert.equal(result.attributed[1].image, identity);
  assert.equal(result.attributed[0].fileOffset, 0x3040n);
  assert.equal(result.attributed[1].fileOffset, 0x3040n);
  assert.equal(result.episodes[0].verdict, 'violation');
  assert.equal(result.episodes[1].verdict, 'pass');
  assert.equal(result.verdict, 'violation');
});

test('mapping reset restores later observations without repairing earlier uncertainty', () => {
  const result = replay([
    start, { kind: 'map', map: mapping('original') }, enter,
    { kind: 'loss', scope: 'maps', lost: 3 }, hit,
    { kind: 'map', map: mapping('ignored') }, hit,
    { kind: 'map-reset', maps: [mapping('confirmed')] }, hit, leave,
    { ...enter, episode: 'next' }, hit, { ...leave, episode: 'next' },
    stop,
  ]);
  assert.deepEqual(result.attributed.map(item => item.status), ['mapping-loss', 'mapping-loss', 'mapped', 'mapped']);
  assert.deepEqual(result.episodes[0].counts, { 'mapping-loss': 2, required: 1 });
  assert.deepEqual(result.episodes[0].reasons, ['loss-maps', 'mapping-loss']);
  assert.equal(result.episodes[1].verdict, 'pass');
  assert.equal(result.lostRecords, 3);
  assert.equal(result.verdict, 'incomplete');
});

test('probe loss preserves known mappings and confirmed forbidden observations', () => {
  const result = replay([
    start, { kind: 'map', map: mapping('old', undefined, undefined, '456789abcdef1234') }, enter,
    { kind: 'loss', scope: 'probes', lost: 2 }, hit, leave, stop,
  ]);
  assert.equal(result.attributed[0].status, 'mapped');
  assert.equal(result.episodes[0].verdict, 'violation');
  assert.deepEqual(result.episodes[0].reasons, ['forbidden-path-observed', 'loss-probes']);
  assert.equal(result.lostRecords, 2);
});

test('mapping intervals are half-open and slots are isolated by process lifetime', () => {
  const firstMap = mapping('first');
  const secondMap = mapping('second', firstMap.end, '7f0000003000', null);
  const result = replay([
    start, { kind: 'map', map: firstMap }, { kind: 'map', map: secondMap },
    enter, { ...hit, pc: firstMap.end }, hit, leave, stop,
    start, enter, hit, leave, stop,
  ]);
  const [boundary, inside, next] = result.attributed;
  assert.equal(boundary.status, 'anonymous');
  assert.equal(boundary.mapId, 'second');
  assert.equal(inside.status, 'mapped');
  assert.equal(inside.instance, '4.1');
  assert.equal(next.instance, '4.2');
  assert.equal(next.status, 'unmapped');
  assert.equal(result.episodes[0].verdict, 'incomplete');
  assert.equal(result.episodes[1].verdict, 'incomplete');
});

test('timeline rejects overlapping ranges, duplicate maps, and off-lifecycle events', () => {
  assert.throws(() => replay([hit]), /序号 1.*已打开/);
  assert.throws(() => replay([start, start]), /序号 2.*已在使用/);
  assert.throws(() => replay([start, { kind: 'unmap', id: 'missing' }]), /卸载了未观察/);
  assert.throws(() => replay([start, { kind: 'map-reset', maps: [
    mapping('first', '1000', '3000'), mapping('second', '2000', '4000'),
  ] }]), /映射范围冲突/);
  assert.throws(() => replay([start, { kind: 'map-reset', maps: [
    mapping('same', '1000', '2000'), mapping('same', '2000', '3000'),
  ] }]), /映射编号重复/);
});

test('phase matching does not borrow evidence from a different thread or phase', () => {
  const setup = [start, { kind: 'map', map: mapping('code') }];
  const result = replay([
    ...setup, { ...enter, tid: 5, phase: 'other', episode: 'adjacent' },
    enter, { ...hit, tid: 5 }, { ...leave, tid: 5, episode: 'adjacent' },
    leave, hit, stop,
  ]);
  assert.equal(result.outsidePolicyProbes, 2);
  assert.equal(result.episodes[0].verdict, 'violation');
  assert.deepEqual(result.episodes[0].reasons, ['required-path-shortfall']);
  assert.equal(result.stages[0].observedEpisodes, 1);
  assert.throws(() => replay([...setup, enter, { ...leave, tid: 8 }]), /找不到正在结束/);
  assert.throws(() => replay([...setup, enter, { ...enter, episode: 'other' }]), /进行中的阶段/);
  assert.throws(() => replay([...setup, enter, leave, { ...enter, tid: 8 }]), /阶段编号重复/);
});

test('open phase and unseen phase are incomplete even when a required symbol ran', () => {
  const setup = [start, { kind: 'map', map: mapping('code') }];
  const running = replay([...setup, enter, hit]);
  const exited = replay([...setup, enter, hit, stop]);
  const missed = replay([...setup, hit, stop]);
  assert.equal(running.episodes[0].finalSeq, null);
  assert.deepEqual(running.episodes[0].reasons, ['capture-ended-with-open-phase']);
  assert.deepEqual(exited.episodes[0].reasons, ['process-ended-with-open-phase']);
  assert.equal(exited.stages[0].observedEpisodes, 0);
  assert.equal(missed.stages[0].observedEpisodes, 0);
  assert.deepEqual(missed.episodes, []);
  assert.equal(missed.verdict, 'incomplete');
});

test('marker assembly distinguishes loss from truncated transport', () => {
  const lines = [
    'CIPHER-MARKERS\t1', 'OPEN\t1\t12\tworker', 'MAP\t2\t12\tmain\t1000\t2000\t2000\tone',
    'LOSS\t3\t12\tprobes\t2', 'EXIT\t4\t12', 'COMPLETE\t4', '',
  ];
  const fixture = Buffer.from(lines.join('\n'));
  const aliases = new Map([['one', identity]]);
  const rows = unpackMarkers(fixture, aliases);
  assert.equal(rows[1].map.image, identity);
  assert.equal(rows[2].kind, 'loss');
  assert.equal(rows[2].lost, 2);
  assert.throws(() => unpackMarkers(fixture, new Map()), /未登记/);
  assert.throws(() => unpackMarkers(Buffer.from(lines.slice(0, 5).join('\n') + '\n'), aliases), /未正常结束/);
  assert.throws(() => unpackMarkers(Buffer.from(lines.join('\n').replace('COMPLETE\t4', 'COMPLETE\t3')), aliases), /计数不匹配/);
});
