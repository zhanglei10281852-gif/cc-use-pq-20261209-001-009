import { check, InputError } from '../contracts.js';

const EXEC = 1;
const PROGRAM_HEADER = 56;
const SECTION_HEADER = 64;
const SYMBOL_SIZE = 24;
const MAX_TABLE_ENTRIES = 500000;
const MAX_ADDRESS = 1n << 64n;
const functionTypes = new Set([2, 10]);

function fileIndex(value, bytes, label) {
  check(value <= BigInt(bytes.length), label + ' 越过文件边界');
  return Number(value);
}

function region(bytes, offset, size, label) {
  const start = fileIndex(offset, bytes, label);
  const stop = fileIndex(offset + size, bytes, label);
  return bytes.subarray(start, stop);
}

function table(bytes, offset, entrySize, count, label) {
  check(count <= MAX_TABLE_ENTRIES && (count === 0 || offset >= 64n), label + ' 数量或位置无效');
  return region(bytes, offset, BigInt(entrySize) * BigInt(count), label);
}

function align4(value) {
  return Math.ceil(value / 4) * 4;
}

function gnuBuildIds(bytes) {
  const ids = [];
  let cursor = 0;
  while (cursor < bytes.length) {
    check(bytes.length - cursor >= 12, 'ELF note 头不完整');
    const nameSize = bytes.readUInt32LE(cursor);
    const valueSize = bytes.readUInt32LE(cursor + 4);
    const type = bytes.readUInt32LE(cursor + 8);
    const nameOffset = cursor + 12;
    const valueOffset = nameOffset + align4(nameSize);
    const next = valueOffset + align4(valueSize);
    check(next <= bytes.length, 'ELF note 超出区间');
    if (type === 3 && bytes.subarray(nameOffset, nameOffset + nameSize).equals(Buffer.from('GNU\0'))) {
      check(valueSize >= 4 && valueSize <= 32, 'ELF build ID 长度无效');
      ids.push(bytes.subarray(valueOffset, valueOffset + valueSize).toString('hex'));
    }
    cursor = next;
  }
  return ids;
}

function programHeaders(bytes) {
  const entrySize = bytes.readUInt16LE(54);
  const count = bytes.readUInt16LE(56);
  check(entrySize === PROGRAM_HEADER && count > 0 && count < 65535, 'ELF 程序表尺寸无效');
  const data = table(bytes, bytes.readBigUInt64LE(32), entrySize, count, 'ELF 程序表');
  const loads = [];
  const ids = new Set();
  for (let index = 0; index < count; index += 1) {
    const row = data.subarray(index * entrySize, (index + 1) * entrySize);
    const type = row.readUInt32LE(0);
    const flags = row.readUInt32LE(4);
    const file = row.readBigUInt64LE(8);
    const virtual = row.readBigUInt64LE(16);
    const size = row.readBigUInt64LE(32);
    const memory = row.readBigUInt64LE(40);
    if (type === 4) {
      for (const id of gnuBuildIds(region(bytes, file, size, 'ELF PT_NOTE'))) {
        ids.add(id);
      }
    }
    if (type === 1) {
      check(size <= memory && virtual + memory <= MAX_ADDRESS, 'ELF 可装载范围无效');
      fileIndex(file + size, bytes, 'ELF PT_LOAD');
      if ((flags & EXEC) && size > 0n) {
        check(file % 4096n === virtual % 4096n, 'ELF 可执行区段无法按页映射');
        loads.push({ file, fileEnd: file + size, virtual, virtualEnd: virtual + size });
      }
    }
  }
  check(loads.length > 0, 'ELF 没有可执行范围');
  check(ids.size === 1, 'ELF 缺少唯一的 GNU build ID');
  return { loads, identity: ids.values().next().value };
}

function sectionHeaders(bytes) {
  const offset = bytes.readBigUInt64LE(40);
  const count = bytes.readUInt16LE(60);
  if (offset === 0n && count === 0) {
    return [];
  }
  const size = bytes.readUInt16LE(58);
  check(size === SECTION_HEADER && count > 0, '不支持的 ELF 节表尺寸');
  const data = table(bytes, offset, size, count, 'ELF 节表');
  const sections = [];
  for (let index = 0; index < count; index += 1) {
    const row = data.subarray(index * size, (index + 1) * size);
    sections.push({
      type: row.readUInt32LE(4),
      flags: row.readBigUInt64LE(8),
      address: row.readBigUInt64LE(16),
      offset: row.readBigUInt64LE(24),
      size: row.readBigUInt64LE(32),
      link: row.readUInt32LE(40),
      unit: row.readBigUInt64LE(56),
    });
  }
  return sections;
}

function stringAt(bytes, offset) {
  check(offset < bytes.length, 'ELF 符号名偏移越界');
  const stop = bytes.indexOf(0, offset);
  check(stop >= 0, 'ELF 符号名缺少结束字节');
  return bytes.toString('utf8', offset, stop);
}

function readSymbols(bytes, sections, loads) {
  const symbols = new Map();
  let visited = 0;
  for (const section of sections) {
    if (section.type !== 2 && section.type !== 11) {
      continue;
    }
    check(section.unit === BigInt(SYMBOL_SIZE) && section.size % section.unit === 0n, 'ELF 符号表尺寸无效');
    const strings = sections[section.link];
    check(strings?.type === 3, 'ELF 符号字符串表无效');
    const names = region(bytes, strings.offset, strings.size, 'ELF 字符串表');
    const entries = region(bytes, section.offset, section.size, 'ELF 符号表');
    visited += entries.length / SYMBOL_SIZE;
    check(visited <= MAX_TABLE_ENTRIES, 'ELF 符号条目超限');
    for (let offset = 0; offset < entries.length; offset += SYMBOL_SIZE) {
      const type = entries[offset + 4] & 0xf;
      const index = entries.readUInt16LE(offset + 6);
      const owner = sections[index];
      if (!functionTypes.has(type) || index === 0 || !owner || !(owner.flags & 4n)) {
        continue;
      }
      const start = entries.readBigUInt64LE(offset + 8);
      const size = entries.readBigUInt64LE(offset + 16);
      const end = start + size;
      if (size === 0n || start < owner.address || end > owner.address + owner.size) {
        continue;
      }
      if (!loads.some(load => start >= load.virtual && end <= load.virtualEnd)) {
        continue;
      }
      const name = stringAt(names, entries.readUInt32LE(offset));
      if (name.length > 0 && name.length <= 4096) {
        const key = start.toString(16) + '/' + end.toString(16) + '/' + name;
        symbols.set(key, { name, start, end });
      }
    }
  }
  return Array.from(symbols.values()).sort((a, b) => a.start < b.start ? -1 : a.start > b.start ? 1 : 0);
}

class SymbolRanges {
  #rows;
  #maxEnd = [];

  constructor(rows) {
    this.#rows = rows;
    let high = 0n;
    for (const { end } of rows) {
      high = end > high ? end : high;
      this.#maxEnd.push(high);
    }
  }

  find(address) {
    let lo = 0;
    let hi = this.#rows.length;
    while (lo < hi) {
      const middle = (lo + hi) >>> 1;
      if (this.#rows[middle].start <= address) {
        lo = middle + 1;
      } else {
        hi = middle;
      }
    }
    const hits = new Set();
    for (let index = lo - 1; index >= 0 && this.#maxEnd[index] > address; index -= 1) {
      const row = this.#rows[index];
      if (row.end > address) {
        hits.add(row.name);
      }
    }
    return Array.from(hits).sort();
  }
}

export function loadElf(bytes) {
  check(bytes.length >= 64 && bytes.subarray(0, 4).equals(Buffer.from([127, 69, 76, 70])), '输入不是 ELF 文件');
  check(bytes[4] === 2 && bytes[5] === 1 && bytes[6] === 1, '仅支持 little-endian ELF64');
  const type = bytes.readUInt16LE(16);
  check((type === 2 || type === 3) && bytes.readUInt16LE(18) === 62, '仅支持 x86-64 原生执行件');
  check(bytes.readUInt32LE(20) === 1 && bytes.readUInt16LE(52) === 64, 'ELF 文件头版本或尺寸无效');
  const { loads, identity } = programHeaders(bytes);
  const ranges = new SymbolRanges(readSymbols(bytes, sectionHeaders(bytes), loads));

  return {
    identity,
    attribute(fileOffset) {
      const candidates = loads.filter(load => fileOffset >= load.file && fileOffset < load.fileEnd);
      const virtuals = new Set(candidates.map(load => load.virtual + fileOffset - load.file));
      if (virtuals.size === 0) {
        return { status: 'outside-executable-segment' };
      }
      if (virtuals.size > 1) {
        return { status: 'ambiguous-segment' };
      }
      const virtual = virtuals.values().next().value;
      const symbols = ranges.find(virtual);
      if (symbols.length > 128) {
        return { status: 'ambiguous-symbol-limit', virtual: virtual.toString(16) };
      }
      if (symbols.length === 0) {
        return { status: 'symbol-unavailable', virtual: virtual.toString(16) };
      }
      return { status: 'attributed', virtual: virtual.toString(16), symbols };
    },
  };
}

export function verifiedImage(bytes, identity) {
  const parsed = loadElf(bytes);
  if (parsed.identity !== identity) {
    throw new InputError('ELF 内部 build ID 与登记值不一致：' + identity);
  }
  return parsed;
}
