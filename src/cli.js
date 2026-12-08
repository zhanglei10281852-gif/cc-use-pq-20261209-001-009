import { assemble } from './capture/assemble.js';
import { explain } from './dossier/explain.js';
import { analyze } from './dossier/analyze.js';
import { readReport, saveReport } from './dossier/archive.js';
import { compareReports } from './dossier/compare.js';
import { readRechecks, submitRecheck } from './dossier/recheck.js';
import { InputError } from './contracts.js';

const USAGE = [
  '密径 · 密码迁移离线取证',
  'node src/cli.js assemble <执行标记清单> <材料输出目录>',
  'node src/cli.js explain <演练清单> <归档目录> <演练编号> <首序号> [末序号]',
  'node src/cli.js analyze <演练清单> <归档目录>',
  'node src/cli.js show <归档目录> <演练编号>',
  'node src/cli.js compare <归档目录> <基准编号> <候选编号>',
  'node src/cli.js recheck <归档目录> <原演练编号> <复验清单>',
  'node src/cli.js recheck-show <归档目录> <原演练编号>',
].join('\n');

async function execute([command, ...args]) {
  if (command === 'assemble' && args.length === 2) {
    return assemble(args[0], args[1]);
  }
  if (command === 'explain' && (args.length === 4 || args.length === 5)) {
    const [manifest, root, run, first, last = first] = args;
    if (![first, last].every(value => /^[1-9][0-9]{0,4}$/.test(value))) {
      throw new InputError('事件序号需要正整数');
    }
    return explain(manifest, await readReport(root, run), Number(first), Number(last));
  }
  if (command === 'analyze' && args.length === 2) {
    const report = await analyze(args[0]);
    const saved = await saveReport(args[1], report);
    return { ...saved, verdict: report.verdict };
  }
  if (command === 'show' && args.length === 2) {
    return readReport(args[0], args[1]);
  }
  if (command === 'compare' && args.length === 3) {
    const [before, after] = await Promise.all([readReport(args[0], args[1]), readReport(args[0], args[2])]);
    return compareReports(before, after);
  }
  if (command === 'recheck' && args.length === 3) {
    return submitRecheck(args[0], args[1], args[2]);
  }
  if (command === 'recheck-show' && args.length === 2) {
    return readRechecks(args[0], args[1]);
  }
  throw new InputError('命令或参数无效\n' + USAGE);
}

if (process.argv.length === 3 && process.argv[2] === '--help') {
  console.log(USAGE);
} else {
  try {
    console.log(JSON.stringify(await execute(process.argv.slice(2)), null, 2));
  } catch (error) {
    console.error(error instanceof InputError ? error.message : error.code === 'ENOENT' ? '找不到输入或归档' : error.message);
    process.exitCode = 1;
  }
}
