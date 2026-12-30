import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import {
	mkdtempSync,
	readdirSync,
	readFileSync,
	rmSync,
	statSync,
	symlinkSync,
	writeFileSync
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { snapshotSource } from './snapshot-source.mjs';

// As build-release.sh sets it, because git gives a file its mode through it.
process.umask(0o022);

function fixture(t) {
	const directory = mkdtempSync(join(tmpdir(), 'source-capture-'));
	t.after(() => rmSync(directory, { recursive: true, force: true }));
	const repository = join(directory, 'repository');
	execFileSync('git', ['init', '-q', repository]);
	writeFileSync(join(repository, '.gitignore'), 'ignored\n');
	writeFileSync(join(repository, 'tracked'), 'original');
	writeFileSync(join(repository, 'program'), '#!/bin/sh\n', { mode: 0o755 });
	return { directory, repository, commit: () => commit(repository) };
}

function commit(repository) {
	const git = (...args) => execFileSync('git', ['-C', repository, ...args]);
	git('add', '.');
	git(
		...['user.name=test', 'user.email=test@example.com', 'commit.gpgsign=false'].flatMap(
			(setting) => ['-c', setting]
		),
		...['commit', '-q', '-m', 'Add the source']
	);
}

test('captures the commit, whatever the checkout holds besides', (t) => {
	const { directory, repository, commit } = fixture(t);
	commit();
	writeFileSync(join(repository, 'tracked'), 'an edit');
	writeFileSync(join(repository, 'staged'), 'a staged file');
	execFileSync('git', ['-C', repository, 'add', 'staged']);
	writeFileSync(join(repository, 'new'), 'a new file');
	rmSync(join(repository, 'program'));
	const destination = join(directory, 'snapshot');
	snapshotSource(repository, destination);
	assert.deepEqual(readdirSync(destination).sort(), ['.gitignore', 'program', 'tracked']);
	assert.equal(readFileSync(join(destination, 'tracked'), 'utf8'), 'original');
	assert.equal(statSync(join(destination, 'program')).mode & 0o777, 0o755);
	assert.equal(statSync(join(destination, 'tracked')).mode & 0o777, 0o644);
	// The checkout keeps its own index, and nothing else stays behind.
	const staged = execFileSync('git', ['-C', repository, 'diff', '--cached', '--name-only']);
	assert.equal(staged.toString(), 'staged\n');
	assert.deepEqual(readdirSync(directory).sort(), ['repository', 'snapshot']);

	symlinkSync('tracked', join(repository, 'linked'));
	commit();
	assert.throws(() => snapshotSource(repository, join(directory, 'linked')), /link/);
});

test('captures edits and new source, excludes ignored files, and remains independent', (t) => {
	const { directory, repository, commit } = fixture(t);
	commit();
	writeFileSync(join(repository, 'tracked'), 'captured');
	writeFileSync(join(repository, 'new'), 'new source');
	writeFileSync(join(repository, 'ignored'), 'not build input');
	const destination = join(directory, 'snapshot');
	snapshotSource(repository, destination, true);
	writeFileSync(join(repository, 'tracked'), 'later edit');
	assert.equal(readFileSync(join(destination, 'tracked'), 'utf8'), 'captured');
	assert.equal(readFileSync(join(destination, 'new'), 'utf8'), 'new source');
	assert.throws(() => readFileSync(join(destination, 'ignored')), { code: 'ENOENT' });
	assert.throws(() => readFileSync(join(destination, '.git')), { code: 'ENOENT' });
});

test('omits deleted source and rejects links and an in-repository destination', (t) => {
	const { directory, repository, commit } = fixture(t);
	commit();
	rmSync(join(repository, 'tracked'));
	const destination = join(directory, 'snapshot');
	snapshotSource(repository, destination, true);
	assert.throws(() => readFileSync(join(destination, 'tracked')), { code: 'ENOENT' });
	assert.throws(() => snapshotSource(repository, join(repository, 'snapshot'), true), /outside/);
	symlinkSync(repository, join(directory, 'alias'));
	assert.throws(
		() => snapshotSource(repository, join(directory, 'alias/snapshot'), true),
		/outside/
	);
	symlinkSync(join(repository, '.gitignore'), join(repository, 'linked'));
	assert.throws(() => snapshotSource(repository, join(directory, 'linked-snapshot'), true), /link/);
});
