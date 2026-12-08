import { randomUUID } from 'node:crypto';
import { mkdir, open, rename, rmdir, unlink } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import {
  canonical, check, digest, fields, identifier, integer, list, parseJson, readBounded, sha256, unique,
} from '../contracts.js';
import { analyze } from './analyze.js';
import { readReport, sealReport, syncDirectory } from './archive.js';

const LEDGER_LIMIT = 16 * 1024 * 1024;
const MAX_SUBMISSIONS = 256;
const MAX_EVIDENCE = 256;
const LOCK_WAIT_MS = 10000;
const OUTCOMES = new Set(['accepted', 'rejected']);
const VERDICTS = new Set(['pass', 'violation', 'incomplete']);

function stageKeyOf(item) {
  return item.process + '/' + item.phase;
}

function itemKeyOf(item) {
  return item.process + '/' + item.phase + '/' + item.episode;
}

function itemKey(value) {
  check(
    typeof value === 'string'
      && /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,79}(\/[a-zA-Z0-9][a-zA-Z0-9_.-]{0,79}){2}$/.test(value),
    '待核事项标识无效',
  );
  return value;
}

function reasonList(value) {
  return list(value, '判定原因', row => identifier(row, '判定原因'), 32);
}

function itemRecord(row) {
  fields(row, ['process', 'phase', 'episode', 'instance', 'reasons', 'coveredBy']);
  identifier(row.process, '进程角色');
  identifier(row.phase, '业务阶段');
  identifier(row.episode, '阶段实例');
  identifier(row.instance, '进程实例');
  reasonList(row.reasons);
  list(row.coveredBy, '覆盖登记', digest, MAX_SUBMISSIONS);
  return row;
}

function evidenceRecord(row) {
  fields(row, ['process', 'phase', 'episode', 'verdict', 'reasons']);
  identifier(row.process, '进程角色');
  identifier(row.phase, '业务阶段');
  identifier(row.episode, '阶段实例');
  check(VERDICTS.has(row.verdict), '复验证据结论无效');
  reasonList(row.reasons);
  return row;
}

function submissionRecord(row) {
  fields(row, ['digest', 'recheckRun', 'trace', 'outcome', 'reason', 'detail', 'covered', 'outOfScope', 'evidence']);
  digest(row.digest);
  identifier(row.recheckRun, '复验编号');
  digest(row.trace);
  check(OUTCOMES.has(row.outcome), '复验办理结果无效');
  if (row.reason !== null) {
    identifier(row.reason, '复验拒收理由');
  }
  if (row.detail !== null) {
    canonical(row.detail);
  }
  list(row.covered, '覆盖事项', itemKey, 75000);
  integer(row.outOfScope, '范围外阶段数', 0, 75000);
  list(row.evidence, '复验证据', evidenceRecord, MAX_EVIDENCE);
  return row;
}

function closureRecord(row) {
  fields(row, ['item', 'instance', 'recheckRun', 'digest']);
  itemKey(row.item);
  identifier(row.instance, '进程实例');
  identifier(row.recheckRun, '复验编号');
  digest(row.digest);
  return row;
}

export function validateLedgerShape(ledger) {
  fields(ledger, ['schema', 'run', 'original', 'items', 'closures', 'submissions']);
  check(ledger.schema === 1, '复验记录版本无效');
  identifier(ledger.run, '演练编号');
  digest(ledger.original);
  const items = list(ledger.items, '待核事项', itemRecord, 75000);
  const submissions = list(ledger.submissions, '复验登记', submissionRecord, MAX_SUBMISSIONS);
  const closures = list(ledger.closures, '补证记录', closureRecord, 75000);
  unique(submissions, row => row.digest, '复验登记');
  unique(submissions, row => row.recheckRun, '复验编号');
  const accepted = new Set(submissions.filter(row => row.outcome === 'accepted').map(row => row.digest));
  for (const item of items) {
    for (const by of item.coveredBy) {
      check(accepted.has(by), '待核事项引用了未登记的复验');
    }
  }
  for (const closure of closures) {
    check(accepted.has(closure.digest), '补证记录引用了未登记的复验');
  }
  return ledger;
}

function sealLedger(ledger) {
  validateLedgerShape(ledger);
  return { schema: 1, digest: sha256(canonical(ledger)), ledger };
}

function ledgerPath(root, run) {
  return join(resolve(root), identifier(run, '演练编号') + '.recheck.json');
}

async function readLedger(root, run) {
  let raw;
  try {
    raw = await readBounded(ledgerPath(root, run), LEDGER_LIMIT);
  } catch (error) {
    if (error.code === 'ENOENT') {
      return null;
    }
    throw error;
  }
  const envelope = parseJson(raw.toString('utf8'), '复验记录');
  fields(envelope, ['schema', 'digest', 'ledger']);
  check(envelope.schema === 1, '复验记录信封版本无效');
  digest(envelope.digest);
  check(sealLedger(envelope.ledger).digest === envelope.digest, '复验记录摘要不符');
  check(envelope.ledger.run === run, '复验记录编号与请求不符');
  return envelope.ledger;
}

async function writeLedger(root, ledger) {
  const envelope = sealLedger(ledger);
  const bytes = Buffer.from(JSON.stringify(envelope) + '\n');
  check(bytes.length <= LEDGER_LIMIT, '复验记录超过文件限制');
  const temporary = join(resolve(root), '.pending-' + randomUUID());
  try {
    const file = await open(temporary, 'wx', 0o600);
    try {
      await file.writeFile(bytes);
      await file.sync();
    } finally {
      await file.close();
    }
    await rename(temporary, ledgerPath(root, ledger.run));
    await syncDirectory(resolve(root));
  } finally {
    await unlink(temporary).catch(error => {
      if (error.code !== 'ENOENT') {
        throw error;
      }
    });
  }
}

async function acquireLock(path) {
  const deadline = Date.now() + LOCK_WAIT_MS;
  for (;;) {
    try {
      await mkdir(path);
      return;
    } catch (error) {
      if (error.code !== 'EEXIST') {
        throw error;
      }
      check(Date.now() < deadline, '复验记录正被其他办理占用');
      await new Promise(wait => setTimeout(wait, 25));
    }
  }
}

function pendingItems(report) {
  const items = [];
  for (const stage of report.stages) {
    for (const episode of stage.episodes) {
      if (episode.verdict === 'incomplete') {
        items.push({
          process: stage.process,
          phase: stage.phase,
          episode: episode.episode,
          instance: episode.instance,
          reasons: episode.reasons,
        });
      }
    }
  }
  return items;
}

function upheldViolations(report) {
  const upheld = [];
  for (const stage of report.stages) {
    for (const episode of stage.episodes) {
      if (episode.verdict === 'violation') {
        upheld.push({
          key: itemKeyOf({ process: stage.process, phase: stage.phase, episode: episode.episode }),
          process: stage.process,
          phase: stage.phase,
          episode: episode.episode,
          instance: episode.instance,
          reasons: episode.reasons,
        });
      }
    }
  }
  return upheld;
}

function freshLedger(report, originalDigest) {
  return {
    schema: 1,
    run: report.run,
    original: originalDigest,
    items: pendingItems(report).map(item => ({ ...item, coveredBy: [] })),
    closures: [],
    submissions: [],
  };
}

function qualify(report, items, upheld) {
  if (items.some(item => item.coveredBy.length === 0)) {
    return 'pending';
  }
  if (upheld.length > 0) {
    return 'violation-upheld';
  }
  for (const stage of report.stages) {
    const recovered = items.filter(item => item.process === stage.process && item.phase === stage.phase
      && (item.reasons.includes('process-ended-with-open-phase')
        || item.reasons.includes('capture-ended-with-open-phase'))).length;
    if (stage.observedEpisodes + recovered < stage.minimumEpisodes) {
      return 'pending';
    }
  }
  return 'released';
}

function buildsByRole(images) {
  const byRole = new Map();
  for (const image of images) {
    if (!byRole.has(image.role)) {
      byRole.set(image.role, new Set());
    }
    byRole.get(image.role).add(image.identity);
  }
  return byRole;
}

function buildChanges(original, recheck) {
  const before = buildsByRole(original);
  const changed = new Map();
  for (const image of recheck) {
    const registered = before.get(image.role);
    if (registered === undefined || registered.has(image.identity)) {
      continue;
    }
    if (!changed.has(image.role)) {
      changed.set(image.role, { role: image.role, original: Array.from(registered).sort(), recheck: [] });
    }
    changed.get(image.role).recheck.push(image.identity);
  }
  return Array.from(changed.values(), row => ({ ...row, recheck: row.recheck.sort() }))
    .sort((a, b) => a.role.localeCompare(b.role, 'en'));
}

function onOriginalBuilds(episode, originals) {
  const required = episode.evidence?.required;
  if (!Array.isArray(required) || required.length === 0) {
    return false;
  }
  return required.every(entry => originals.get(entry.role)?.has(entry.image));
}

function evaluateSubmission(report, items, recheck) {
  const reject = (reason, detail) => ({
    outcome: 'rejected', reason, detail, coveredIndices: [], outOfScope: 0, evidence: [],
  });
  if (recheck.run === report.run) {
    return reject('recheck-run-not-independent', { run: recheck.run });
  }
  if (recheck.policy.sha256 !== report.policy.sha256) {
    return reject('policy-mismatch', { original: report.policy.sha256, recheck: recheck.policy.sha256 });
  }
  if (recheck.capture.machine !== report.capture.machine || recheck.capture.clock !== report.capture.clock) {
    return reject('capture-environment-mismatch', {
      original: { machine: report.capture.machine, clock: report.capture.clock },
      recheck: { machine: recheck.capture.machine, clock: recheck.capture.clock },
    });
  }
  const changed = buildChanges(report.images, recheck.images);
  if (changed.length > 0) {
    return reject('image-build-changed', changed);
  }
  if (items.length === 0) {
    return reject('no-pending-items', null);
  }
  const episodes = [];
  for (const stage of recheck.stages) {
    for (const episode of stage.episodes) {
      episodes.push({ process: stage.process, phase: stage.phase, ...episode });
    }
  }
  const needed = new Set(items.map(stageKeyOf));
  const inScope = episodes.filter(episode => needed.has(stageKeyOf(episode)));
  if (inScope.length === 0) {
    return reject('requests-out-of-scope', {
      needed: Array.from(needed).sort(),
      observed: Array.from(new Set(episodes.map(stageKeyOf))).sort(),
    });
  }
  const originals = buildsByRole(report.images);
  const coveredIndices = [];
  const claimed = new Set();
  const evidence = [];
  for (const episode of inScope) {
    if (evidence.length < MAX_EVIDENCE) {
      evidence.push({
        process: episode.process,
        phase: episode.phase,
        episode: episode.episode,
        verdict: episode.verdict,
        reasons: episode.reasons,
      });
    }
    if (episode.verdict !== 'pass' || !onOriginalBuilds(episode, originals)) {
      continue;
    }
    const index = items.findIndex((item, at) => !claimed.has(at) && itemKeyOf(item) === itemKeyOf(episode));
    if (index < 0) {
      continue;
    }
    claimed.add(index);
    coveredIndices.push(index);
  }
  return {
    outcome: 'accepted',
    reason: null,
    detail: null,
    coveredIndices,
    outOfScope: episodes.length - inScope.length,
    evidence,
  };
}

function present(ledger, report, submission, created, closed) {
  return {
    run: ledger.run,
    recheckRun: submission.recheckRun,
    digest: submission.digest,
    outcome: submission.outcome,
    created,
    reason: submission.reason,
    detail: submission.detail,
    covered: submission.covered,
    closed,
    open: ledger.items.filter(item => item.coveredBy.length === 0).map(itemKeyOf),
    qualification: qualify(report, ledger.items, upheldViolations(report)),
  };
}

export async function submitRecheck(root, run, manifestPath) {
  const envelope = await readReport(root, run);
  const recheck = await analyze(manifestPath);
  const sealed = sealReport(recheck);
  const lock = join(resolve(root), '.recheck-' + identifier(run, '演练编号') + '.lock');
  await acquireLock(lock);
  try {
    const ledger = (await readLedger(root, run)) ?? freshLedger(envelope.report, envelope.digest);
    check(ledger.original === envelope.digest, '复验记录与归档原件不符');
    const duplicate = ledger.submissions.find(row => row.digest === sealed.digest);
    if (duplicate) {
      return present(ledger, envelope.report, duplicate, false, []);
    }
    check(!ledger.submissions.some(row => row.recheckRun === recheck.run), '复验编号已登记其他内容：' + recheck.run);
    check(ledger.submissions.length < MAX_SUBMISSIONS, '复验登记数量超限');
    const evaluation = evaluateSubmission(envelope.report, ledger.items, recheck);
    const submission = {
      digest: sealed.digest,
      recheckRun: recheck.run,
      trace: recheck.capture.sha256,
      outcome: evaluation.outcome,
      reason: evaluation.reason,
      detail: evaluation.detail,
      covered: evaluation.coveredIndices.map(index => itemKeyOf(ledger.items[index])),
      outOfScope: evaluation.outOfScope,
      evidence: evaluation.evidence,
    };
    ledger.submissions.push(submission);
    const closed = [];
    for (const index of evaluation.coveredIndices) {
      const item = ledger.items[index];
      item.coveredBy.push(sealed.digest);
      if (item.coveredBy.length === 1) {
        ledger.closures.push({
          item: itemKeyOf(item), instance: item.instance, recheckRun: recheck.run, digest: sealed.digest,
        });
        closed.push(itemKeyOf(item));
      }
    }
    await writeLedger(root, ledger);
    return present(ledger, envelope.report, submission, true, closed);
  } finally {
    await rmdir(lock).catch(error => {
      if (error.code !== 'ENOENT') {
        throw error;
      }
    });
  }
}

export async function readRechecks(root, run) {
  const envelope = await readReport(root, run);
  const ledger = await readLedger(root, run);
  check(ledger === null || ledger.original === envelope.digest, '复验记录与归档原件不符');
  const current = ledger ?? freshLedger(envelope.report, envelope.digest);
  const runsByDigest = new Map(current.submissions.map(row => [row.digest, row.recheckRun]));
  const upheld = upheldViolations(envelope.report);
  return {
    run: envelope.report.run,
    original: { run: envelope.report.run, digest: envelope.digest, verdict: envelope.report.verdict },
    qualification: qualify(envelope.report, current.items, upheld),
    items: current.items.map(item => ({
      key: itemKeyOf(item),
      process: item.process,
      phase: item.phase,
      episode: item.episode,
      instance: item.instance,
      originalReasons: item.reasons,
      status: item.coveredBy.length > 0 ? 'closed' : 'pending',
      coveredBy: item.coveredBy.map(by => ({ run: runsByDigest.get(by), digest: by })),
    })),
    open: current.items.filter(item => item.coveredBy.length === 0).map(itemKeyOf),
    upheld,
    closures: current.closures.map(closure => ({
      item: closure.item,
      instance: closure.instance,
      original: { run: envelope.report.run, digest: envelope.digest },
      recheck: { run: closure.recheckRun, digest: closure.digest },
    })),
    submissions: current.submissions.map(row => ({
      recheck: { run: row.recheckRun, digest: row.digest, trace: row.trace },
      outcome: row.outcome,
      reason: row.reason,
      detail: row.detail,
      covered: row.covered,
      outOfScope: row.outOfScope,
      evidence: row.evidence,
    })),
  };
}
