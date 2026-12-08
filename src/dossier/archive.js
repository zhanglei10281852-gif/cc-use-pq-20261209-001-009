import { randomUUID } from 'node:crypto';
import { link, mkdir, open, unlink } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { canonical, check, digest, fields, identifier, parseJson, readBounded, sha256 } from '../contracts.js';

import { validateReportShape } from './report-format.js';

const REPORT_LIMIT = 64 * 1024 * 1024;

function pathFor(root, run) {
  return join(resolve(root), identifier(run, '演练编号') + '.json');
}

export function sealReport(report) {
  validateReportShape(report);
  return { schema: 1, digest: sha256(canonical(report)), report };
}

export function verifyReport(envelope, expectedRun) {
  fields(envelope, ['schema', 'digest', 'report']);
  check(envelope.schema === 1, '归档信封版本无效');
  digest(envelope.digest);
  const sealed = sealReport(envelope.report);
  check(sealed.digest === envelope.digest, '归档报告摘要不符');
  check(expectedRun === undefined || envelope.report.run === expectedRun, '归档报告编号与请求不符');
  return envelope;
}

export async function readReport(root, run) {
  const raw = await readBounded(pathFor(root, run), REPORT_LIMIT);
  return verifyReport(parseJson(raw.toString('utf8'), '归档报告'), run);
}

export async function syncDirectory(root) {
  if (process.platform === 'win32') {
    return;
  }
  const directory = await open(root, 'r');
  try {
    await directory.sync();
  } finally {
    await directory.close();
  }
}

export async function saveReport(root, report) {
  const destination = pathFor(root, report.run);
  const envelope = sealReport(report);
  const bytes = Buffer.from(JSON.stringify(envelope) + '\n');
  check(bytes.length <= REPORT_LIMIT, '归档报告超过文件限制');
  await mkdir(root, { recursive: true });
  const temporary = join(root, '.pending-' + randomUUID());
  try {
    const file = await open(temporary, 'wx', 0o600);
    try {
      await file.writeFile(bytes);
      await file.sync();
    } finally {
      await file.close();
    }
    let created = true;
    try {
      await link(temporary, destination);
    } catch (error) {
      if (error.code !== 'EEXIST') {
        throw error;
      }
      const previous = await readReport(root, report.run);
      check(previous.digest === envelope.digest, '演练编号已归档其他内容：' + report.run);
      created = false;
    }
    await syncDirectory(root);
    return { run: report.run, digest: envelope.digest, created };
  } finally {
    await unlink(temporary).catch(error => {
      if (error.code !== 'ENOENT') {
        throw error;
      }
    });
  }
}
