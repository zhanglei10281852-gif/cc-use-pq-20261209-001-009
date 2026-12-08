import { createHash } from 'node:crypto';
import { mkdir, realpath, rmdir, unlink, writeFile } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import { AuditPolicy } from '../audit/policy.js';
import {
  check, enclosedFile, fields, identifier, list, parseJson, readBounded, sha256, unique,
} from '../contracts.js';
import { ProcessEpisodes } from '../runtime/address-space.js';
import { loadElf } from '../runtime/elf-image.js';
import { unpackMarkers, MARKER_LIMIT } from './markers.js';
import { readTrace, TRACE_LIMIT } from './stream.js';

const MAX_IMAGE = 32 * 1024 * 1024;
const MAX_TOTAL_IMAGES = 96 * 1024 * 1024;

function imageSpec(row) {
  fields(row, ['alias', 'role', 'path']);
  identifier(row.alias, '执行件别名');
  identifier(row.role, '执行件角色');
  return row;
}

async function inspectImages(root, specs) {
  unique(specs, item => item.alias, '执行件别名');
  const images = [];
  let total = 0;
  for (const spec of specs) {
    const source = await enclosedFile(root, spec.path);
    const bytes = await readBounded(source, Math.min(MAX_IMAGE, MAX_TOTAL_IMAGES - total));
    total += bytes.length;
    const { identity } = loadElf(bytes);
    const record = {
      identity,
      role: spec.role,
      path: identity + '.elf',
      sha256: sha256(bytes),
    };
    images.push({ alias: spec.alias, record, bytes });
  }
  unique(images, item => item.record.identity, 'build ID');
  return images;
}

function encodeTrace(run, events) {
  const lines = [{ kind: 'header', version: 1, run, machine: 'x86_64', clock: 'monotonic-ns', pageSize: 4096 }, ...events];
  const hasher = createHash('sha256');
  const binary = [];
  let size = 0;
  for (const event of lines) {
    const line = Buffer.from(JSON.stringify(event) + '\n');
    size += line.length;
    check(size <= TRACE_LIMIT, '规范化采集超限');
    hasher.update(line);
    binary.push(line);
  }
  binary.push(Buffer.from(JSON.stringify({ kind: 'seal', events: events.length, sha256: hasher.digest('hex') }) + '\n'));
  const bytes = Buffer.concat(binary);
  const trace = readTrace(bytes);
  const processes = new ProcessEpisodes();
  for (const event of trace.events) {
    processes.observe(event);
  }
  return bytes;
}

export async function assemble(sessionPath, output) {
  const request = resolve(sessionPath);
  const destination = resolve(output);
  const source = dirname(request);
  const raw = await readBounded(request, 512 * 1024);
  const session = parseJson(raw.toString('utf8'), '执行标记清单');
  fields(session, ['schema', 'run', 'markers', 'images', 'policy']);
  check(session.schema === 1, '执行标记清单版本无效');
  identifier(session.run, '演练编号');
  new AuditPolicy(session.policy);
  const images = await inspectImages(source, list(session.images, '执行件清单', imageSpec, 64));
  const aliases = new Map(images.map(({ alias, record }) => [alias, record.identity]));
  const markers = await readBounded(await enclosedFile(source, session.markers), MARKER_LIMIT);
  const events = unpackMarkers(markers, aliases);
  const trace = encodeTrace(session.run, events);
  const manifest = {
    schema: 1,
    trace: 'capture.ndjson',
    artifacts: images.map(({ record }) => record),
    policy: session.policy,
  };

  const parent = await realpath(dirname(destination));
  check(parent === dirname(destination), '材料输出的父路径指向链接');
  await mkdir(destination);
  const staged = [];
  async function write(name, bytes) {
    const path = join(destination, name);
    staged.push(path);
    await writeFile(path, bytes, { flag: 'wx', mode: 0o600 });
  }
  try {
    for (const { record, bytes } of images) {
      await write(record.path, bytes);
    }
    await write('capture.ndjson', trace);
    await write('manifest.json', JSON.stringify(manifest, null, 2) + '\n');
    return { run: session.run, manifest: join(destination, 'manifest.json'), events: events.length };
  } catch (error) {
    await Promise.all(staged.map(path => unlink(path).catch(cleanup => {
      if (cleanup.code !== 'ENOENT') {
        throw cleanup;
      }
    })));
    await rmdir(destination);
    throw error;
  }
}
