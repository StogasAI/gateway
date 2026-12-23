import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { nameFiles } from './manifest.mjs';

const tag = 'v1.2.3';
const commit = 'c'.repeat(40);
const digest = (algorithm, text) => createHash(algorithm).update(text).digest('hex');
const named = (text) => ({
	sha256: digest('sha256', text),
	sha512: digest('sha512', text),
	size_bytes: Buffer.byteLength(text)
});
// Each file holds its own name.
const files = [
	'LICENSE',
	'NOTICE',
	'THIRD-PARTY-NOTICES',
	'gateway.igvm',
	'gpl-source.tar',
	'sbom.cdx.json'
];

// The workflow's own check, rather than a second copy of it.
const check = readFileSync(
	new URL('../../../.github/workflows/gateway-igvm-release.yml', import.meta.url),
	'utf8'
)
	.match(/^ {6}- name: Check the payload against its manifest\n {8}run: \|\n((?: {10}.*\n)+)/m)?.[1]
	.replace(/^ {10}/gm, '');

function build(t) {
	const root = mkdtempSync(join(tmpdir(), 'release-manifest-'));
	t.after(() => rmSync(root, { recursive: true, force: true }));
	const release = join(root, 'dist/gateway', tag);
	mkdirSync(release, { recursive: true });
	for (const name of files) writeFileSync(join(release, name), name);
	const manifest = {
		artifacts: { 'gateway.igvm': named('gateway.igvm') },
		schema: 'stogas.gateway.release.v1',
		sequence: 1_000_002_000_003,
		source: { commit, repository: 'https://github.com/StogasAI/gateway', tag }
	};
	writeFileSync(join(release, 'release-manifest.json'), `${JSON.stringify(manifest)}\n`);
	const accepted = (env = {}) => {
		const { status } = spawnSync('bash', ['-c', check], {
			cwd: root,
			env: {
				PATH: process.env.PATH,
				GITHUB_REF_NAME: tag,
				GITHUB_REPOSITORY: 'StogasAI/gateway',
				GITHUB_SHA: commit,
				...env
			}
		});
		return status === 0;
	};
	return { accepted, manifest, release };
}

// Clients accept exactly the launch values that a release names, so this file decides how gateways
// launch. The bits are those of the guest policy in AMD's SEV-SNP firmware ABI specification.
test('every launch policy keeps the host out of the guest', () => {
	const { policies } = JSON.parse(
		readFileSync(new URL('../snp-launch-policies.json', import.meta.url), 'utf8')
	);
	const debug = 1 << 19;
	const migrationAgent = 1 << 18;
	const cxl = 1 << 21;
	const singleSocket = 1 << 20;
	const aes256Xts = 1 << 22;
	const ciphertextHiding = 1 << 24;
	const pageSwapDisable = 1 << 25;
	// Milan cannot encrypt memory with AES-256-XTS, and Turin is the first to hide ciphertext.
	const required = {
		Genoa: singleSocket | pageSwapDisable | aes256Xts,
		Milan: singleSocket | pageSwapDisable,
		Turin: singleSocket | pageSwapDisable | aes256Xts | ciphertextHiding
	};
	assert.ok(policies.length > 0);
	for (const { launch, product_name: product } of policies) {
		const flags = Number(launch.policy);
		assert.equal(flags & (debug | migrationAgent | cxl), 0, product);
		assert.equal(flags & required[product], required[product], product);
		// The firmware refuses a launch below the policy's version, major before minor.
		assert.ok((flags & 0xffff) >= 0x013a, `${product} accepts firmware older than 1.58`);
		assert.equal(launch.vmpl, 0, product);
	}
});

test('the manifest names every file of a release', (t) => {
	const { accepted, manifest, release } = build(t);
	assert.ok(!accepted(), 'The manifest that Guix wrote names only the image');
	nameFiles(release);
	const text = readFileSync(join(release, 'release-manifest.json'), 'utf8');
	const artifacts = Object.fromEntries(files.map((name) => [name, named(name)]));
	assert.equal(text, `${JSON.stringify({ ...manifest, artifacts })}\n`);
	assert.ok(accepted());

	// GitLab's rebuild signs the same names and hashes.
	const { subject } = JSON.parse(
		execFileSync(
			process.execPath,
			[fileURLToPath(new URL('provenance.mjs', import.meta.url)), release],
			{ env: {} }
		)
	);
	assert.deepEqual(
		Object.fromEntries(subject.map(({ name, digest }) => [name, digest.sha256])),
		Object.fromEntries(
			Object.entries({ ...artifacts, 'release-manifest.json': named(text) }).map(
				([name, { sha256 }]) => [name, sha256]
			)
		)
	);
});

test('a release without one of its files fails', (t) => {
	const { release } = build(t);
	rmSync(join(release, 'NOTICE'));
	assert.throws(() => nameFiles(release), /NOTICE/);
});

// Change what the manifest says about one file, in the form that it has.
function rename(release, fields) {
	const path = join(release, 'release-manifest.json');
	const manifest = JSON.parse(readFileSync(path));
	Object.assign(manifest.artifacts.NOTICE, fields);
	writeFileSync(path, `${JSON.stringify(manifest)}\n`);
}

test('the release workflow refuses a payload that differs from its manifest', (t) => {
	const changes = {
		'a file that the manifest does not name': (release) =>
			writeFileSync(join(release, 'kernel-config.txt'), 'CONFIG_X86_64=y'),
		'a missing file': (release) => rmSync(join(release, 'NOTICE')),
		'a changed file': (release) => writeFileSync(join(release, 'sbom.cdx.json'), '{}'),
		'a manifest in another form': (release) => {
			const path = join(release, 'release-manifest.json');
			writeFileSync(path, JSON.stringify(JSON.parse(readFileSync(path)), null, 2));
		},
		'another SHA-256': (release) => rename(release, { sha256: digest('sha256', 'other') }),
		'another SHA-512': (release) => rename(release, { sha512: digest('sha512', 'other') })
	};
	for (const [name, change] of Object.entries(changes)) {
		const { accepted, release } = build(t);
		nameFiles(release);
		change(release);
		assert.ok(!accepted(), name);
	}
	const { accepted, release } = build(t);
	nameFiles(release);
	assert.ok(!accepted({ GITHUB_SHA: 'd'.repeat(40) }), 'another commit');
	assert.ok(!accepted({ GITHUB_REPOSITORY: 'example/gateway' }), 'another repository');
});
