const { existsSync } = require('node:fs');
const { execFileSync } = require('node:child_process');
const path = require('node:path');

const root = path.join(__dirname, '..');
if (existsSync(path.join(root, '.git'))) {
	execFileSync(process.execPath, [require.resolve('lefthook/bin/index.js'), 'install'], {
		cwd: root,
		stdio: 'inherit',
	});
}
