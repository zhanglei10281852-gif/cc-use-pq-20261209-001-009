import { TextDecoder } from 'node:util';
import { address, check, identifier, InputError, integer } from '../contracts.js';

const MARKER_LIMIT = 12 * 1024 * 1024;
const DECODER = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const TID_MAX = 0x7fffffff;

function number(text, name, maximum = TID_MAX) {
  check(/^[1-9][0-9]{0,9}$/.test(text), name + ' 格式无效');
  return integer(Number(text), name, 1, maximum);
}

function command(row, args, expected) {
  check(args.length === expected, row + ' 标记列数无效');
}

function loggedRange(args, images) {
  command('MAP', args, 5);
  const [id, start, end, offset, alias] = args;
  identifier(id, '映射编号');
  address(start);
  address(end);
  address(offset, '文件偏移');
  check(alias === '-' || images.has(alias), '映射引用了未登记的执行件别名');
  return { id, start, end, offset, image: alias === '-' ? null : images.get(alias) };
}

function eventPayload(op, args, images) {
  switch (op) {
    case 'OPEN':
      command(op, args, 1);
      return { kind: 'process-open', process: identifier(args[0], '进程角色') };
    case 'EXIT':
      command(op, args, 0);
      return { kind: 'process-close' };
    case 'MAP':
      return { kind: 'map', map: loggedRange(args, images) };
    case 'UNMAP':
      command(op, args, 1);
      return { kind: 'unmap', id: identifier(args[0], '映射编号') };
    case 'RESET': {
      check(args.length % 5 === 0 && args.length <= 5 * 1024, '映射快照列数无效');
      const maps = [];
      for (let index = 0; index < args.length; index += 5) {
        maps.push(loggedRange(args.slice(index, index + 5), images));
      }
      return { kind: 'map-reset', maps };
    }
    case 'ENTER':
      command(op, args, 3);
      return {
        kind: 'phase-enter', tid: number(args[0], '线程号'),
        phase: identifier(args[1], '业务阶段'), episode: identifier(args[2], '阶段实例'),
      };
    case 'LEAVE':
      command(op, args, 2);
      return {
        kind: 'phase-leave', tid: number(args[0], '线程号'),
        episode: identifier(args[1], '阶段实例'),
      };
    case 'PROBE':
      command(op, args, 2);
      address(args[1], '探针地址');
      return { kind: 'probe', tid: number(args[0], '线程号'), pc: args[1] };
    case 'LOSS':
      command(op, args, 2);
      check(['maps', 'probes', 'both'].includes(args[0]), '标记丢失范围无效');
      return { kind: 'loss', scope: args[0], lost: number(args[1], '丢失记录数') };
    default:
      throw new InputError('未知执行标记 ' + op);
  }
}

export function unpackMarkers(bytes, images) {
  check(bytes.length <= MARKER_LIMIT && bytes.at(-1) === 10, '标记文件超限或末行不完整');
  let data;
  try {
    data = DECODER.decode(bytes);
  } catch (cause) {
    throw new InputError('执行标记编码无效', { cause });
  }
  const rows = data.slice(0, -1).split('\n');
  check(rows[0] === 'CIPHER-MARKERS\t1', '不支持的执行标记格式');
  const events = [];
  let completed = false;
  for (let index = 1; index < rows.length; index += 1) {
    const row = rows[index];
    try {
      check(row.length > 0 && row.length <= 60 * 1024, '执行标记长度无效');
      const [op, ns, pid, ...args] = row.split('\t');
      if (op === 'COMPLETE') {
        check(index === rows.length - 1 && pid === undefined, '完成标记后存在多余数据');
        check(number(ns, '标记总数', 75000) === events.length, '执行标记计数不匹配');
        completed = true;
        continue;
      }
      address(ns, '单调时钟');
      events.push({
        ...eventPayload(op, args, images),
        seq: index,
        ns,
        pid: number(pid, '进程号'),
      });
      check(events.length <= 75000, '执行标记数量超限');
    } catch (cause) {
      throw new InputError('执行标记第 ' + (index + 1) + ' 行：' + cause.message, { cause });
    }
  }
  check(completed, '执行标记未正常结束');
  return events;
}

export { MARKER_LIMIT };
