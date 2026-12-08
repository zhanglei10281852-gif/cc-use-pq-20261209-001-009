import { readdirSync } from 'node:fs';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';

for (const directory of ['src', 'scripts', 'tests']) {
  for (const item of readdirSync(directory, { withFileTypes: true, recursive: true })) {
    if (!item.isFile() || !item.name.endsWith('.js')) {
      continue;
    }
    const args = ['--check', join(item.parentPath, item.name)];
    const processResult = spawnSync(process.execPath, args, { stdio: 'inherit' });
    if (processResult.error || processResult.status !== 0) {
      throw new Error('语法检查失败：' + args[1], { cause: processResult.error });
    }
  }
}
