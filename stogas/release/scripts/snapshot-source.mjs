import { execFileSync } from 'node:child_process';
import { chmodSync, copyFileSync, lstatSync, mkdirSync, realpathSync, rmSync } from 'node:fs';
import { basename, dirname, isAbsolute, relative, resolve, sep } from 'node:path';
import { pathToFileURL } from 'node:url';

// Capture the source once: the files of the checked-out commit, whatever the checkout holds
// besides, or with `allowDirty` its tracked edits and non-ignored new files too. Both language
// builds consume this directory, never the changing checkout or its build caches.
export function snapshotSource(repository, destination, allowDirty = false) {
	const root = realpathSync(repository);
	const target = resolve(realpathSync(dirname(resolve(destination))), basename(destination));
	// A commit is read through an index of its own, so what the checkout has staged stays out.
	const index = `${target}.index`;
	const env = allowDirty ? process.env : { ...process.env, GIT_INDEX_FILE: index };
	const git = (...args) =>
		execFileSync('git', ['-C', root, ...args], { encoding: 'utf8', env, maxBuffer: 16 << 20 });
	if (realpathSync(git('rev-parse', '--show-toplevel').trim()) !== root) {
		throw new Error('Source must be a repository root.');
	}
	const child = relative(root, target);
	if (child === '' || (!isAbsolute(child) && child !== '..' && !child.startsWith(`..${sep}`))) {
		throw new Error('Source snapshot must be outside its repository.');
	}
	mkdirSync(target);
	if (!allowDirty) {
		git('read-tree', 'HEAD');
		if (!/^(100(644|755) [^\0]*\0)*$/.test(git('ls-files', '--stage', '-z')))
			throw new Error('Source snapshot contains a link, submodule, or special file.');
		git('checkout-index', '--all', `--prefix=${target}${sep}`);
		rmSync(index);
		return;
	}
	const files = new Set(
		git('ls-files', '-z', '--cached', '--others', '--exclude-standard').split('\0').filter(Boolean)
	);
	for (const file of [...files].sort()) {
		const source = resolve(root, file);
		let before;
		try {
			before = lstatSync(source, { bigint: true });
		} catch (error) {
			if (error.code === 'ENOENT') continue; // A tracked file deleted in the worktree.
			throw error;
		}
		if (!before.isFile() || !realpathSync(source).startsWith(root + sep)) {
			throw new Error('Source snapshot contains a link, submodule, or special file.');
		}
		const output = resolve(target, file);
		mkdirSync(dirname(output), { recursive: true });
		copyFileSync(source, output);
		chmodSync(output, (before.mode & 0o111n) === 0n ? 0o644 : 0o755);
		const after = lstatSync(source, { bigint: true });
		if (
			before.ino !== after.ino ||
			before.size !== after.size ||
			before.mtimeNs !== after.mtimeNs ||
			before.ctimeNs !== after.ctimeNs
		) {
			throw new Error('Source changed while being captured; retry the build.');
		}
	}
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
	if (process.argv.length !== 4)
		throw new Error('usage: snapshot-source.mjs <repository> <destination>');
	snapshotSource(process.argv[2], process.argv[3], process.env.STOGAS_RELEASE_ALLOW_DIRTY === '1');
}
