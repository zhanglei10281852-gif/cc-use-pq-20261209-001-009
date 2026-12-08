import { check, unique } from '../contracts.js';

function stageKey(stage) {
  return stage.process + '/' + stage.phase;
}

function stageIndex(report) {
  return unique(report.stages, stageKey, '归档覆盖阶段');
}

function symbols(stage) {
  return unique(stage.witnesses, item => JSON.stringify([item.role, item.symbol, item.category]), '路径观察');
}

function difference(before, after) {
  return Array.from(before.keys()).filter(key => !after.has(key)).sort().map(key => before.get(key));
}

function uncertainties(stage) {
  return Array.from(new Set(stage.episodes.flatMap(episode => episode.reasons)
    .filter(reason => reason !== 'forbidden-path-observed' && reason !== 'required-path-shortfall'))).sort();
}

function compareStage(key, before, after) {
  const oldSymbols = symbols(before);
  const newSymbols = symbols(after);
  const change = {
    stage: key,
    before: before.verdict,
    after: after.verdict,
    episodesBefore: before.observedEpisodes,
    episodesAfter: after.observedEpisodes,
    uncertaintyBefore: uncertainties(before),
    uncertaintyAfter: uncertainties(after),
    newWitnesses: difference(newSymbols, oldSymbols),
    unobservedWitnesses: difference(oldSymbols, newSymbols),
  };
  if (after.verdict === 'violation' && before.verdict !== 'violation') {
    return { ...change, disposition: 'regressed' };
  }
  if (after.verdict === 'pass' && before.verdict !== 'pass') {
    return { ...change, disposition: 'resolved' };
  }
  if (after.verdict === 'incomplete' || before.verdict === 'incomplete') {
    return { ...change, disposition: 'not-comparable' };
  }
  return { ...change, disposition: 'stable' };
}

export function compareReports(before, after) {
  const left = before.report;
  const right = after.report;
  check(left.policy.sha256 === right.policy.sha256, '报告使用了不同规则，无法直接比较');
  check(left.capture.machine === right.capture.machine && left.capture.clock === right.capture.clock, '报告运行环境不兼容');
  const first = stageIndex(left);
  const second = stageIndex(right);
  check(first.size === second.size && Array.from(first.keys()).every(key => second.has(key)), '报告覆盖范围不一致');
  return {
    policy: left.policy,
    baseline: { run: left.run, digest: before.digest },
    candidate: { run: right.run, digest: after.digest },
    stages: Array.from(first.keys()).sort().map(key => compareStage(key, first.get(key), second.get(key))),
  };
}
