import { execFileSync } from 'node:child_process';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const SOURCE = fileURLToPath(new URL('../fixtures/native/', import.meta.url));
const ROOT = fileURLToPath(new URL('..', import.meta.url));

function run(file, args, cwd) {
  return execFileSync(file, args, { cwd, encoding: 'utf8', timeout: 15000, maxBuffer: 2 * 1024 * 1024 });
}

export async function temporary(action) {
  const root = await mkdtemp(join(tmpdir(), 'cipher-route-'));
  try {
    return await action(root);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
}

export function compile(root) {
  const provider = join(SOURCE, 'provider.c');
  const common = ['-O0', '-Wall', '-Wextra', '-Werror', '-fPIC', '-shared', '-Wl,--build-id=sha1'];
  run('gcc', [...common, provider, '-lcrypto', '-o', 'legacy.so'], root);
  run('gcc', [...common, '-DCANDIDATE', provider, '-lcrypto', '-o', 'candidate.so'], root);
  run('gcc', ['-O0', '-Wall', '-Wextra', '-Werror', join(SOURCE, 'rehearsal.c'), '-ldl', '-o', 'rehearsal'], root);
}

export function rebuildCandidate(root) {
  const provider = join(SOURCE, 'provider.c');
  run('gcc', ['-O0', '-g', '-Wall', '-Wextra', '-Werror', '-fPIC', '-shared', '-Wl,--build-id=sha1',
    '-DCANDIDATE', provider, '-lcrypto', '-o', 'candidate.so'], root);
}

export function cli(...args) {
  return JSON.parse(run(process.execPath, ['src/cli.js', ...args], ROOT));
}

export async function collect(root, mode, runId = mode) {
  const source = join(root, runId + '-markers');
  await mkdir(source, { recursive: true });
  const policy = JSON.parse(await readFile(join(SOURCE, 'policy.json'), 'utf8'));
  const images = [];
  for (const alias of ['legacy', 'candidate']) {
    const path = alias + '.so';
    const bytes = await readFile(join(root, path));
    await writeFile(join(source, path), bytes);
    images.push({ alias, role: alias, path });
  }
  const markers = run(join(root, 'rehearsal'), [mode], root);
  await writeFile(join(source, 'markers.tsv'), markers);
  const session = join(source, 'session.json');
  await writeFile(session, JSON.stringify({ schema: 1, run: runId, markers: 'markers.tsv', images, policy }));
  return { session, markers, source };
}

export async function prepare(root, mode, runId = mode) {
  const input = await collect(root, mode, runId);
  return { ...input, ...cli('assemble', input.session, join(root, runId + '-bundle')) };
}
