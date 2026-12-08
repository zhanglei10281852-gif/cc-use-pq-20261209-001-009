import { createHash } from 'node:crypto';
import { lstat, open, realpath } from 'node:fs/promises';
import { isAbsolute, relative, resolve, sep } from 'node:path';

export class InputError extends Error {
  constructor(message, options) {
    super(message, options);
    this.name = 'InputError';
  }
}

export function check(condition, message) {
  if (!condition) {
    throw new InputError(message);
  }
}

export function fields(value, required, optional = []) {
  check(value && typeof value === 'object' && !Array.isArray(value), '需要 JSON 对象');
  for (const key of required) {
    check(Object.hasOwn(value, key), '缺少字段 ' + key);
  }
  for (const key of Object.keys(value)) {
    check(required.includes(key) || optional.includes(key), '未知字段 ' + key);
  }
  return value;
}

export function identifier(value, name) {
  check(typeof value === 'string' && /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,79}$/.test(value), name + ' 无效');
  return value;
}

export function symbolName(value) {
  check(typeof value === 'string' && /^[a-zA-Z_][a-zA-Z0-9_.$@-]{0,191}$/.test(value), '符号名无效');
  return value;
}

export function integer(value, name, minimum = 0, maximum = Number.MAX_SAFE_INTEGER) {
  check(Number.isSafeInteger(value) && value >= minimum && value <= maximum, name + ' 超出范围');
  return value;
}

export function address(value, name = '地址') {
  check(typeof value === 'string' && /^(0|[1-9a-f][0-9a-f]{0,15})$/.test(value), name + ' 需要规范十六进制');
  return BigInt('0x' + value);
}

export function sha256(value) {
  return createHash('sha256').update(value).digest('hex');
}

export function digest(value) {
  check(typeof value === 'string' && /^[a-f0-9]{64}$/.test(value), '无效的 SHA-256');
  return value;
}

export function buildId(value) {
  check(typeof value === 'string' && /^(?:[a-f0-9]{2}){4,32}$/.test(value), '无效的 ELF 构建标识');
  return value;
}

export function list(value, name, convert, maximum, minimum = 0) {
  check(Array.isArray(value) && value.length >= minimum && value.length <= maximum, name + ' 条目数超出范围');
  return value.map(convert);
}

export function unique(items, keyOf, name) {
  const lookup = new Map();
  for (const item of items) {
    const key = keyOf(item);
    check(!lookup.has(key), name + ' 重复：' + key);
    lookup.set(key, item);
  }
  return lookup;
}

export function parseJson(text, name) {
  try {
    return JSON.parse(text);
  } catch (cause) {
    throw new InputError(name + ' 不是有效 JSON', { cause });
  }
}

export function canonical(value) {
  if (Array.isArray(value)) {
    return '[' + value.map(canonical).join(',') + ']';
  }
  if (value !== null && typeof value === 'object') {
    const entries = Object.keys(value).sort().map(key => JSON.stringify(key) + ':' + canonical(value[key]));
    return '{' + entries.join(',') + '}';
  }
  const serialized = JSON.stringify(value);
  check(serialized !== undefined, '归档数据含有不可序列化值');
  return serialized;
}

export async function enclosedFile(root, name) {
  check(typeof name === 'string' && name.length <= 240 && !isAbsolute(name), '采集资料路径无效');
  const segments = name.split('/');
  check(segments.every(component => /^[a-zA-Z0-9][a-zA-Z0-9_.-]*$/.test(component)), '采集资料路径越界');
  const parent = await realpath(root);
  const candidate = resolve(parent, ...segments);
  const resource = await realpath(candidate);
  const remainder = relative(parent, resource);
  check(remainder !== '..' && !remainder.startsWith('..' + sep) && !isAbsolute(remainder), '采集资料路径越界');
  check(resource === candidate, '采集资料路径指向链接');
  return resource;
}

export async function readBounded(path, limit) {
  check((await lstat(path)).isFile(), '输入需要普通文件');
  const file = await open(path, 'r');
  try {
    const stat = await file.stat();
    check(stat.isFile() && stat.size <= limit, '输入超出文件限制');
    const buffer = Buffer.allocUnsafe(stat.size);
    let offset = 0;
    while (offset < buffer.length) {
      const { bytesRead } = await file.read(buffer, offset, buffer.length - offset, offset);
      check(bytesRead > 0, '输入文件在读取中缩短');
      offset += bytesRead;
    }
    const tail = await file.read(Buffer.alloc(1), 0, 1, offset);
    check(tail.bytesRead === 0, '输入文件在读取中增长');
    return buffer;
  } finally {
    await file.close();
  }
}
