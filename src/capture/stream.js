import { createHash } from 'node:crypto';
import { TextDecoder } from 'node:util';
import {
  address, buildId, check, digest, fields, identifier, InputError, integer, list, parseJson, sha256,
} from '../contracts.js';

export const TRACE_LIMIT = 16 * 1024 * 1024;
const LINE_LIMIT = 64 * 1024;
const EVENT_LIMIT = 75000;
const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

function decodeLine(bytes, number) {
  check(bytes.length > 0 && bytes.length <= LINE_LIMIT, '采集第 ' + number + ' 行长度无效');
  try {
    return parseJson(decoder.decode(bytes), '采集第 ' + number + ' 行');
  } catch (cause) {
    throw new InputError('采集第 ' + number + ' 行编码或记录无效', { cause });
  }
}

function header(row) {
  fields(row, ['kind', 'version', 'run', 'machine', 'clock', 'pageSize']);
  check(row.kind === 'header' && row.version === 1, '不支持的采集格式');
  check(row.machine === 'x86_64' && row.clock === 'monotonic-ns', '不支持的采集架构或时钟');
  check(row.pageSize === 4096, '不支持的采集页大小');
  identifier(row.run, '演练编号');
  return row;
}

function processId(value) {
  return integer(value, '进程号', 1, 0x7fffffff);
}

function threadId(value) {
  return integer(value, '线程号', 1, 0x7fffffff);
}

function mapping(row) {
  fields(row, ['id', 'start', 'end', 'offset', 'image']);
  identifier(row.id, '映射编号');
  const start = address(row.start);
  const end = address(row.end);
  const offset = address(row.offset, '文件偏移');
  check(start < end && [start, end, offset].every(value => value % 4096n === 0n), '映射范围需要按页对齐');
  check(offset + end - start <= (1n << 64n), '映射文件范围溢出');
  if (row.image !== null) {
    buildId(row.image);
  }
  return { id: row.id, start, end, offset, image: row.image };
}

const COMMON = ['kind', 'seq', 'ns', 'pid'];

function event(row, expectedSeq, previousNs) {
  const seq = integer(row.seq, '事件序号', 1, EVENT_LIMIT);
  check(seq === expectedSeq, '采集序号不连续：' + expectedSeq);
  const ns = address(row.ns, '单调时钟');
  check(ns >= previousNs, '采集时钟回退：' + seq);
  const pid = processId(row.pid);
  const common = { seq, ns, pid, kind: row.kind };
  switch (row.kind) {
    case 'process-open':
      fields(row, [...COMMON, 'process']);
      return { ...common, process: identifier(row.process, '进程角色') };
    case 'process-close':
      fields(row, COMMON);
      return common;
    case 'map':
      fields(row, [...COMMON, 'map']);
      return { ...common, map: mapping(row.map) };
    case 'unmap':
      fields(row, [...COMMON, 'id']);
      return { ...common, id: identifier(row.id, '映射编号') };
    case 'map-reset':
      fields(row, [...COMMON, 'maps']);
      return { ...common, maps: list(row.maps, '映射快照', mapping, 1024) };
    case 'phase-enter':
      fields(row, [...COMMON, 'tid', 'phase', 'episode']);
      return {
        ...common, tid: threadId(row.tid),
        phase: identifier(row.phase, '业务阶段'), episode: identifier(row.episode, '阶段实例'),
      };
    case 'phase-leave':
      fields(row, [...COMMON, 'tid', 'episode']);
      return { ...common, tid: threadId(row.tid), episode: identifier(row.episode, '阶段实例') };
    case 'probe':
      fields(row, [...COMMON, 'tid', 'pc']);
      return { ...common, tid: threadId(row.tid), pc: address(row.pc, '探针地址') };
    case 'loss':
      fields(row, [...COMMON, 'lost', 'scope']);
      check(row.scope === 'maps' || row.scope === 'probes' || row.scope === 'both', '丢失范围无效');
      return { ...common, scope: row.scope, lost: integer(row.lost, '丢失记录数', 1, 0x7fffffff) };
    default:
      throw new InputError('未知采集事件 ' + row.kind);
  }
}

export function readTrace(bytes) {
  check(Buffer.isBuffer(bytes) && bytes.length <= TRACE_LIMIT && bytes.at(-1) === 10, '采集超限或末行不完整');
  const body = createHash('sha256');
  const events = [];
  let offset = 0;
  let first;
  let sealed = false;
  let number = 0;
  let previousNs = 0n;
  while (offset < bytes.length) {
    number += 1;
    const end = bytes.indexOf(10, offset);
    const row = decodeLine(bytes.subarray(offset, end), number);
    check(row && typeof row === 'object' && !Array.isArray(row), '采集记录需要对象');
    if (number === 1) {
      first = header(row);
    } else if (row.kind === 'seal') {
      fields(row, ['kind', 'events', 'sha256']);
      check(row.events === events.length && digest(row.sha256) === body.digest('hex'), '采集封存校验失败');
      check(end === bytes.length - 1, '封存记录后还有数据');
      sealed = true;
      break;
    } else {
      const next = event(row, events.length + 1, previousNs);
      events.push(next);
      previousNs = next.ns;
    }
    body.update(bytes.subarray(offset, end + 1));
    offset = end + 1;
  }
  check(sealed, '采集缺少封存记录');
  return { header: first, events, traceDigest: sha256(bytes) };
}
