import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { test } from 'node:test';
import { dirname, join } from 'node:path';
import { readFile, readdir, symlink, writeFile } from 'node:fs/promises';
import { cli, collect, compile, prepare, temporary } from '../scripts/rehearsal.js';
import { analyze } from '../src/dossier/analyze.js';
import { saveReport, readReport } from '../src/dossier/archive.js';
import { assemble } from '../src/capture/assemble.js';
import { ArtifactCatalog } from '../src/runtime/catalog.js';
import { loadElf } from '../src/runtime/elf-image.js';

test('native probe resolves inside GNU readelf address and dynamic mapping', async () => {
  await temporary(async root => {
    compile(root);
    const input = await prepare(root, 'candidate');
    const result = await analyze(input.manifest);
    const seal = result.stages.find(stage => stage.phase === 'seal');
    const probe = seal.episodes[0].evidence.required[0];
    const native = execFileSync('readelf', ['-Ws', join(root, 'candidate.so')], { encoding: 'utf8' });
    const match = native.match(/^\s+\d+:\s+([a-f0-9]+)\s+(\d+)\s+FUNC\s+GLOBAL\s+DEFAULT\s+\d+\s+provider_digest$/m);
    assert.ok(match);
    const first = BigInt('0x' + match[1]);
    const last = first + BigInt(match[2]);
    const position = BigInt('0x' + probe.virtual);
    assert.ok(position >= first && position < last);
    const map = input.markers.split('\n').map(line => line.split('\t')).find(row => row[0] === 'MAP' && row[3] === 'message');
    assert.equal(probe.mapId, map[3]);
    const pointer = BigInt('0x' + probe.pc);
    assert.equal(BigInt('0x' + probe.fileOffset), pointer - BigInt('0x' + map[4]) + BigInt('0x' + map[6]));
    const notes = execFileSync('readelf', ['-n', join(root, 'candidate.so')], { encoding: 'utf8' });
    assert.equal(probe.image, notes.match(/Build ID:\s+([a-f0-9]+)/)[1]);
    assert.equal(seal.verdict, 'pass');
  });
});

test('catalog differentiates absent, corrupt, wrongly identified and symbol-free evidence', async () => {
  await temporary(async root => {
    compile(root);
    const input = await prepare(root, 'candidate');
    const manifest = JSON.parse(await readFile(input.manifest, 'utf8'));
    const before = await analyze(input.manifest);
    const strict = before.stages.find(stage => stage.phase === 'seal');
    const hit = strict.episodes[0].evidence.required[0];
    const path = join(dirname(input.manifest), hit.image + '.elf');
    const original = await readFile(path);
    const noSymbols = Buffer.from(original);
    noSymbols.writeBigUInt64LE(0n, 40);
    noSymbols.writeUInt16LE(0, 60);
    const missingSymbol = loadElf(noSymbols);
    assert.equal(missingSymbol.identity, hit.image);
    assert.equal(missingSymbol.attribute(BigInt('0x' + hit.fileOffset)).status, 'symbol-unavailable');
    assert.equal(missingSymbol.attribute(0n).status, 'outside-executable-segment');
    await writeFile(path, Buffer.alloc(original.length));
    await assert.rejects(analyze(input.manifest), /执行件摘要不匹配/);
    await writeFile(path, original);
    const record = manifest.artifacts.find(item => item.identity === hit.image);
    await assert.rejects(ArtifactCatalog.from([{ ...record, identity: 'abcd1234' }], dirname(path)), /build ID 与登记值不一致/);
    const limited = { ...manifest, artifacts: manifest.artifacts.filter(item => item.identity !== hit.image) };
    await writeFile(input.manifest, JSON.stringify(limited));
    const partial = await analyze(input.manifest);
    assert.equal(partial.verdict, 'incomplete');
    assert.deepEqual(partial.stages[1].episodes[0].reasons, ['image-unavailable']);
    assert.equal(partial.stages[0].verdict, 'pass');
  });
});

test('archive grants one immutable run under concurrent publication and retries', async () => {
  await temporary(async root => {
    compile(root);
    const input = await prepare(root, 'baseline');
    const report = await analyze(input.manifest);
    const archive = join(root, 'archive');
    const copies = await Promise.all(Array.from({ length: 6 }, () => saveReport(archive, report)));
    assert.equal(copies.filter(item => item.created).length, 1);
    assert.equal(new Set(copies.map(item => item.digest)).size, 1);
    assert.deepEqual(await readdir(archive), ['baseline.json']);
    const altered = { ...report, outsidePolicyProbes: report.outsidePolicyProbes + 1 };
    await assert.rejects(saveReport(archive, altered), /演练编号已归档其他内容/);
    assert.equal((await readReport(archive, 'baseline')).digest, copies[0].digest);
    const physical = join(archive, 'baseline.json');
    const tampered = JSON.parse(await readFile(physical, 'utf8'));
    tampered.report.outsidePolicyProbes += 1;
    await writeFile(physical, JSON.stringify(tampered));
    await assert.rejects(readReport(archive, 'baseline'), /归档报告摘要不符/);
    await assert.rejects(readReport(archive, '../escape'), /演练编号 无效/);
  });
});

test('an earlier transport failure cannot publish a bundle or masquerade as a completed trace', async () => {
  await temporary(async root => {
    compile(root);
    const input = await collect(root, 'loss', 'unfinished');
    const raw = join(input.source, 'markers.tsv');
    const original = await readFile(raw, 'utf8');
    await writeFile(raw, original.replace(/^COMPLETE.*\n/m, ''));
    const destination = join(root, 'bundle');
    await assert.rejects(assemble(input.session, destination), /标记未正常结束/);
    assert.ok(!(await readdir(root)).includes('bundle'));
    await writeFile(raw, original);
    const { manifest } = await assemble(input.session, destination);
    const completed = await analyze(manifest);
    assert.equal(completed.verdict, 'incomplete');
    assert.equal(completed.lostRecords, 1);
    assert.throws(() => cli('assemble', input.session, destination), /EEXIST/);
    assert.equal((await analyze(manifest)).capture.sha256, completed.capture.sha256);
  });
});

test('review reconstructs actual reasons and compares only compatible archived content', async () => {
  await temporary(async root => {
    compile(root);
    const dayOne = await prepare(root, 'baseline');
    const rollout = await prepare(root, 'candidate');
    const missing = await prepare(root, 'loss');
    const archive = join(root, 'archive');
    for (const item of [dayOne, rollout, missing]) {
      cli('analyze', item.manifest, archive);
    }
    const report = cli('show', archive, 'loss');
    const probe = report.report.stages[1].episodes[0].evidence['mapping-loss'][0];
    const recovered = cli('explain', missing.manifest, archive, 'loss', String(probe.seq - 1), String(probe.seq));
    assert.equal(recovered.reportDigest, report.digest);
    assert.equal(recovered.events[0].kind, 'loss');
    assert.equal(recovered.events[0].scope, 'maps');
    assert.equal(recovered.events[1].phase.category, 'mapping-loss');
    assert.equal(recovered.events[1].attribution.status, 'mapping-loss');
    assert.throws(() => cli('explain', rollout.manifest, archive, 'loss', String(probe.seq)), /演练编号与归档不一致/);
    const comparison = cli('compare', archive, 'baseline', 'candidate');
    const [negotiate, seal] = comparison.stages;
    assert.equal(negotiate.disposition, 'stable');
    assert.equal(seal.disposition, 'resolved');
    assert.equal(seal.newWitnesses[0].role, 'candidate');
    assert.equal(seal.unobservedWitnesses[0].role, 'legacy');
    const changed = await prepare(root, 'candidate', 'other-policy');
    const manifest = JSON.parse(await readFile(changed.manifest, 'utf8'));
    manifest.policy.stages[1].minimum = 2;
    await writeFile(changed.manifest, JSON.stringify(manifest));
    cli('analyze', changed.manifest, archive);
    assert.throws(() => cli('compare', archive, 'candidate', 'other-policy'), /不同规则/);
  });
});

test('analyze neither follows local symlinks nor consumes files outside the case', async () => {
  await temporary(async root => {
    compile(root);
    const input = await prepare(root, 'candidate');
    const catalog = JSON.parse(await readFile(input.manifest, 'utf8'));
    await symlink(join(dirname(input.manifest), catalog.trace), join(dirname(input.manifest), 'alias.ndjson'));
    const future = { ...catalog, trace: 'alias.ndjson' };
    await writeFile(input.manifest, JSON.stringify(future));
    await assert.rejects(analyze(input.manifest), /路径指向链接/);
    future.trace = '../run.tsv';
    await writeFile(input.manifest, JSON.stringify(future));
    await assert.rejects(analyze(input.manifest), /资料路径越界/);
  });
});
