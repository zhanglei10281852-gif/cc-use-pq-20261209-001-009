import { address, buildId, check, digest, fields, identifier, integer, list, unique } from '../contracts.js';

const verdicts = new Set(['pass', 'violation', 'incomplete']);
const MAX_EVENTS = 75000;
const mandatoryTraceFields = ['machine', 'clock', 'events', 'sha256'];

function verdict(value) {
  check(verdicts.has(value), '归档结论无效');
}

function imageRecord(row) {
  fields(row, ['identity', 'role', 'sha256']);
  buildId(row.identity);
  identifier(row.role, '执行件角色');
  digest(row.sha256);
  return row;
}

function symbolList(symbols) {
  const names = list(symbols, '归属符号', name => {
    check(typeof name === 'string' && name.length > 0 && name.length <= 4096, '归属符号无效');
    return name;
  }, 128, 1);
  unique(names, name => name, '归属符号');
}

function probe(item, category, first, end) {
  fields(item, ['seq', 'pc', 'status'], ['mapId', 'image', 'fileOffset', 'role', 'virtual', 'symbols']);
  integer(item.seq, '探针序号', first + 1, end - 1);
  address(item.pc, '探针地址');
  identifier(item.status, '地址归属结果');
  if (item.mapId !== undefined) {
    identifier(item.mapId, '地址映射');
  }
  if (item.image !== undefined) {
    buildId(item.image);
    address(item.fileOffset, '执行件偏移');
  }
  if (item.role !== undefined) {
    identifier(item.role, '执行件角色');
  }
  if (item.virtual !== undefined) {
    address(item.virtual, 'ELF 虚拟地址');
  }
  if (item.status === 'attributed') {
    check(item.image && item.role && item.virtual, '命中证据缺少执行件身份');
    symbolList(item.symbols);
  } else {
    check(item.symbols === undefined && item.status === category, '未知证据与归属不一致');
  }
  return item;
}

function episode(value, stage, maxSeq) {
  fields(value, [
    'process', 'instance', 'tid', 'phase', 'episode', 'firstSeq', 'finalSeq', 'verdict', 'reasons', 'counts', 'evidence',
  ]);
  check(value.process === stage.process && value.phase === stage.phase, '执行阶段不属于其归档范围');
  identifier(value.instance, '进程实例');
  identifier(value.episode, '阶段实例');
  integer(value.tid, '线程号', 1, 0x7fffffff);
  const first = integer(value.firstSeq, '阶段起始序号', 1, maxSeq);
  const end = value.finalSeq === null ? maxSeq + 1 : integer(value.finalSeq, '阶段结束序号', first + 1, maxSeq);
  verdict(value.verdict);
  list(value.reasons, '判定原因', reason => identifier(reason, '判定原因'), 32);
  check(value.counts && typeof value.counts === 'object' && !Array.isArray(value.counts), '证据计数需要对象');
  return end;
}

function evidenceFields(value, stage, maxSeq) {
  const end = episode(value, stage, maxSeq);
  const categories = Object.keys(value.counts);
  fields(value.evidence, categories);
  for (const category of categories) {
    identifier(category, '证据类别');
    const occurrences = integer(value.counts[category], '证据计数', 1, end - value.firstSeq - 1);
    const rows = list(
      value.evidence[category], '观察证据',
      row => probe(row, category, value.firstSeq, end),
      Math.min(occurrences, 20), 1,
    );
    unique(rows, item => item.seq, '探针序号');
  }
  return value;
}

function stageRecord(row, maxSeq) {
  fields(row, ['process', 'phase', 'minimumEpisodes', 'observedEpisodes', 'verdict', 'episodes', 'witnesses']);
  identifier(row.process, '进程角色');
  identifier(row.phase, '业务阶段');
  integer(row.minimumEpisodes, '约定阶段数', 1, 10000);
  verdict(row.verdict);
  const episodes = list(row.episodes, '阶段观察', item => evidenceFields(item, row, maxSeq), maxSeq);
  unique(episodes, item => item.instance + '/' + item.episode, '阶段编号');
  const observed = episodes.filter(item => item.finalSeq !== null && !item.reasons.includes('process-ended-with-open-phase')).length;
  check(row.observedEpisodes === observed, '完整观察次数与阶段明细不一致');
  const witnesses = list(row.witnesses, '路径观察', witness => {
    fields(witness, ['role', 'symbol', 'category']);
    identifier(witness.role, '执行件角色');
    identifier(witness.category, '证据类别');
    symbolList([witness.symbol]);
    return witness;
  }, maxSeq * 128);
  unique(witnesses, item => JSON.stringify([item.role, item.symbol, item.category]), '路径观察');
  return row;
}

export function validateReportShape(report) {
  fields(report, ['schema', 'run', 'capture', 'images', 'policy', 'verdict', 'outsidePolicyProbes', 'lostRecords', 'stages']);
  check(report.schema === 1, '归档报告版本无效');
  identifier(report.run, '演练编号');
  fields(report.capture, mandatoryTraceFields);
  check(report.capture.machine === 'x86_64' && report.capture.clock === 'monotonic-ns', '归档采集环境无效');
  const maxSeq = integer(report.capture.events, '采集事件数', 0, MAX_EVENTS);
  digest(report.capture.sha256);
  fields(report.policy, ['id', 'sha256']);
  identifier(report.policy.id, '审计规则编号');
  digest(report.policy.sha256);
  const images = list(report.images, '归档执行件', imageRecord, 64);
  unique(images, item => item.identity, '执行件 build ID');
  verdict(report.verdict);
  integer(report.outsidePolicyProbes, '范围外探针数', 0, maxSeq);
  integer(report.lostRecords, '丢失记录数');
  const stages = list(report.stages, '归档阶段', row => stageRecord(row, maxSeq), 128, 1);
  unique(stages, row => row.process + '/' + row.phase, '覆盖阶段');
  return report;
}
