import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { fixture, hex, pins, release, upstream } from './release-fixture.mjs';
import { bom } from './sbom.mjs';

const gateway = `pkg:github/stogasai/gateway@${release.commit}`;
const vcs = (repository, commit) => `?vcs_url=git%2Bhttps://github.com/${repository}%40${commit}`;
const ntpd = `pkg:cargo/ntpd@1.9.0${vcs('pendulum-project/ntpd-rs', pins.ntpdRs.commit)}`;
const ntpProto = `pkg:cargo/ntp-proto@1.9.0${vcs('pendulum-project/ntpd-rs', pins.ntpdRs.commit)}`;
const pdftext = `pkg:cargo/stogas-pdftext@0.0.0${vcs('StogasAI/gateway', release.commit)}`;
const verifier = vcs('StogasAI/stogas', pins.stogasVerifier.commit);
const edk2 = `pkg:github/tianocore/edk2@${pins.edk2.commit}`;
const systemd = `pkg:github/systemd/systemd@${pins.systemd.commit}`;

test('the bill of materials lists what each program in the image links', (t) => {
	const result = bom(...fixture(t), release);
	const components = Object.fromEntries(result.components.map((item) => [item['bom-ref'], item]));

	assert.deepEqual(
		Object.fromEntries(result.dependencies.map(({ ref, dependsOn }) => [ref, dependsOn])),
		{
			[gateway]: [
				ntpd,
				pdftext,
				'pkg:generic/linux-libre@6.18.67',
				`${gateway}#transports/cmd/stogas-gateway`,
				`${gateway}#transports/cmd/stogas-gateway-init`,
				systemd,
				edk2
			],
			[`${gateway}#transports/cmd/stogas-gateway`]: [
				`pkg:cargo/stogas-ffi@0.1.0-alpha.18${verifier}`,
				'pkg:generic/gcc@16.2.0',
				'pkg:generic/glibc@2.41',
				`${gateway}#core`,
				'pkg:golang/example.com/old@v2.0.0%2Bincompatible',
				'pkg:golang/github.com/google/uuid@v1.6.0',
				'pkg:golang/github.com/maximhq/mcp-go@v0.0.0-20261201222051-03f9d89f8289',
				'pkg:golang/golang.org/x/sys@v0.50.0',
				'pkg:golang/stdlib@1.27.5'
			],
			[`${gateway}#transports/cmd/stogas-gateway-init`]: [
				'pkg:golang/golang.org/x/sys@v0.50.0',
				'pkg:golang/stdlib@1.27.5'
			],
			[`pkg:cargo/stogas-ffi@0.1.0-alpha.18${verifier}`]: [
				`pkg:cargo/stogas-core@0.1.0-alpha.18${verifier}`,
				'pkg:generic/rust@1.98.1'
			],
			[`pkg:cargo/stogas-core@0.1.0-alpha.18${verifier}`]: ['pkg:cargo/wasi@0.14.7%2Bwasi-0.2.4'],
			'pkg:cargo/wasi@0.14.7%2Bwasi-0.2.4': [],
			[ntpd]: [
				'pkg:cargo/digest@0.10.7',
				'pkg:cargo/libc@0.2.191',
				ntpProto,
				'pkg:generic/gcc@14.3.0',
				'pkg:generic/glibc@2.41',
				'pkg:generic/rust@1.98.1'
			],
			[ntpProto]: ['pkg:cargo/digest@0.10.7'],
			'pkg:cargo/digest@0.10.7': ['pkg:cargo/generic-array@0.14.7'],
			'pkg:cargo/generic-array@0.14.7': [],
			'pkg:cargo/libc@0.2.191': [],
			[pdftext]: [
				'pkg:cargo/libc@0.2.191',
				'pkg:generic/gcc@14.3.0',
				'pkg:generic/glibc@2.41',
				'pkg:generic/rust@1.98.1'
			],
			[edk2]: ['pkg:generic/lzma-sdk@19.00', 'pkg:generic/openssl@3.5.7']
		}
	);
	// Go records no edges between modules, and nothing names what the kernel, the EFI stub, the
	// firmware's libraries and the toolchains' libraries took from other projects.
	assert.deepEqual(result.compositions, [
		{ aggregate: 'complete', dependencies: result.dependencies.map(({ ref }) => ref) },
		{
			aggregate: 'unknown',
			dependencies: [
				'pkg:generic/gcc@14.3.0',
				'pkg:generic/gcc@16.2.0',
				'pkg:generic/glibc@2.41',
				'pkg:generic/linux-libre@6.18.67',
				'pkg:generic/lzma-sdk@19.00',
				'pkg:generic/openssl@3.5.7',
				'pkg:generic/rust@1.98.1',
				`${gateway}#core`,
				systemd,
				'pkg:golang/example.com/old@v2.0.0%2Bincompatible',
				'pkg:golang/github.com/google/uuid@v1.6.0',
				'pkg:golang/github.com/maximhq/mcp-go@v0.0.0-20261201222051-03f9d89f8289',
				'pkg:golang/golang.org/x/sys@v0.50.0',
				'pkg:golang/stdlib@1.27.5'
			]
		}
	]);
	assert.equal(
		Object.keys(components).length,
		result.dependencies.length - 1 + result.compositions[1].dependencies.length
	);

	// A program's hash is the hash of its file in the image, and a crate's the hash of its archive.
	assert.deepEqual(components[ntpd].hashes, [{ alg: 'SHA-256', content: hex('3') }]);
	assert.equal(components[ntpd].type, 'application');
	assert.deepEqual(components['pkg:cargo/digest@0.10.7'].hashes, [
		{ alg: 'SHA-256', content: hex('6') }
	]);
	assert.equal(components[ntpProto].hashes, undefined);
	assert.deepEqual(components[edk2].hashes, [{ alg: 'SHA-256', content: hex('c') }]);
	assert.deepEqual(components['pkg:golang/github.com/google/uuid@v1.6.0'].hashes, [
		{ alg: 'SHA-256', content: '348bda24330eb231c0f27d630212d2833ac0cf2d4782bfa136b6f9edefbde05d' }
	]);

	// Licenses come from Cargo.toml, go-licenses.json and the curated parts.
	const license = (ref) => components[ref].licenses[0].expression;
	assert.equal(license('pkg:cargo/digest@0.10.7'), 'MIT OR Apache-2.0');
	assert.equal(
		license('pkg:golang/github.com/maximhq/mcp-go@v0.0.0-20261201222051-03f9d89f8289'),
		'MIT'
	);
	assert.equal(license('pkg:generic/linux-libre@6.18.67'), 'GPL-2.0-only WITH Linux-syscall-note');
	assert.ok(
		result.components.every(({ licenses }) => licenses?.[0].acknowledgement === 'declared')
	);

	// The producer: Cargo.toml's authors, the producer of a build's own crates, or else whoever holds
	// the source that a crate's repository or a Go module's path names.
	assert.deepEqual(components['pkg:cargo/generic-array@0.14.7'].authors, [
		{ name: 'Bartłomiej Kamiński', email: 'fizyk20@gmail.com' }
	]);
	assert.deepEqual(components[ntpProto].manufacturer, { name: 'Tweede golf' });
	assert.deepEqual(components[pdftext].manufacturer, { name: 'Stogas LLC' });
	assert.deepEqual(components['pkg:cargo/wasi@0.14.7%2Bwasi-0.2.4'].manufacturer, {
		name: 'bytecodealliance',
		url: ['https://github.com/bytecodealliance']
	});
	assert.deepEqual(components['pkg:golang/github.com/google/uuid@v1.6.0'].manufacturer, {
		name: 'google',
		url: ['https://github.com/google']
	});
	assert.deepEqual(components['pkg:golang/example.com/old@v2.0.0%2Bincompatible'].manufacturer, {
		name: 'example.com',
		url: ['https://example.com']
	});
	assert.deepEqual(components[`${gateway}#core`].manufacturer, { name: 'Stogas LLC' });

	// Each crate links to the repository that its Cargo.toml or the build names.
	assert.deepEqual(components['pkg:cargo/generic-array@0.14.7'].externalReferences, [
		{ type: 'vcs', url: 'https://github.com/fizyk20/generic-array.git' }
	]);
	assert.deepEqual(components[ntpProto].externalReferences, [
		{ type: 'vcs', url: 'https://github.com/pendulum-project/ntpd-rs' }
	]);

	// The gateway's copy of Bifrost core names the upstream commit that it last merged.
	assert.deepEqual(components[`${gateway}#core`].pedigree.ancestors, [
		{
			type: 'library',
			name: 'github.com/maximhq/bifrost/core',
			version: upstream,
			purl: `pkg:github/maximhq/bifrost@${upstream}#core`
		}
	]);

	assert.deepEqual(result.metadata, {
		timestamp: '2026-09-21T14:13:20.000Z',
		lifecycles: [{ phase: 'build' }],
		tools: {
			components: [{ type: 'application', name: 'Stogas Gateway release tools', version: 'v1.2.3' }]
		},
		authors: [{ name: 'Stogas LLC' }],
		manufacturer: { name: 'Stogas LLC' },
		supplier: { name: 'Stogas LLC' },
		component: {
			type: 'application',
			'bom-ref': gateway,
			manufacturer: { name: 'Stogas LLC' },
			name: 'stogas-gateway',
			version: 'v1.2.3',
			hashes: [{ alg: 'SHA-256', content: hex('a') }],
			licenses: [{ expression: 'Apache-2.0', acknowledgement: 'declared' }],
			purl: gateway
		},
		licenses: [{ license: { id: 'CC0-1.0' } }]
	});
	// Python's uuid.uuid5(uuid.NAMESPACE_URL, 'pkg:github/stogasai/gateway@v1.2.3').
	assert.equal(result.serialNumber, 'urn:uuid:da481772-8e3f-5ee6-8748-93673cbf5984');
});

test('a crate has no producer when neither its authors nor its repository name one', (t) => {
	const wasi = (repository) => {
		const paths = fixture(t, (value) => {
			const files = value.cargo['stogas-verifier'];
			const metadata = JSON.parse(files['metadata.json']);
			Object.assign(
				metadata.packages.find(({ name }) => name === 'wasi'),
				{
					authors: [' '],
					repository
				}
			);
			files['metadata.json'] = JSON.stringify(metadata);
			return value;
		});
		return bom(...paths, release).components.find(({ name }) => name === 'wasi');
	};
	// No repository, one that is not a URL, and a code host without an account.
	for (const repository of [
		undefined,
		'github.com/bytecodealliance/wasi-rs',
		'https://github.com/'
	]) {
		const { authors, manufacturer } = wasi(repository);
		assert.equal(authors, undefined);
		assert.equal(manufacturer, undefined);
	}
	assert.equal(wasi('github.com/bytecodealliance/wasi-rs').externalReferences, undefined);
});

test('a staging build of a captured verifier tree names no verifier commit', (t) => {
	const result = bom(...fixture(t), { ...release, verifierSnapshot: true });
	assert.ok(result.components.some(({ purl }) => purl === 'pkg:cargo/stogas-ffi@0.1.0-alpha.18'));
	assert.ok(result.components.some(({ purl }) => purl === ntpd));
});

test('an edk2 library that the list does not name stops the build', (t) => {
	const paths = fixture(t, (value) => {
		value.edk2['compiled-sources'] +=
			'MdeModulePkg/Library/BrotliCustomDecompressLib/brotli/c/dec/decode.c\n';
		return value;
	});
	assert.throws(() => bom(...paths, release), /BrotliCustomDecompressLib\/brotli/);
});

test('a Go module without a reviewed license stops the build', (t) => {
	const paths = fixture(t, (value) => {
		value.programs.init.go = value.programs.init.go.replace(
			'golang.org/x/sys\tv0.50.0',
			'golang.org/x/unknown\tv0.1.0'
		);
		return value;
	});
	assert.throws(() => bom(...paths, release), /no license for golang.org\/x\/unknown/);
});

test('go-licenses.json names a license for exactly the modules that the gateway requires', () => {
	const goMod = readFileSync(
		fileURLToPath(new URL('../../../transports/go.mod', import.meta.url)),
		'utf8'
	);
	// A module that another replaces has the license of its replacement.
	const replacements = new Map(
		[...goMod.matchAll(/^replace (\S+) => (\S+) v\S+$/gm)].map(([, path, replacement]) => [
			path,
			replacement
		])
	);
	const required = [...goMod.matchAll(/^\t(\S+) v\S+(?: \/\/ indirect)?$/gm)].map(
		([, path]) => replacements.get(path) ?? path
	);
	const licenses = JSON.parse(
		readFileSync(fileURLToPath(new URL('../go-licenses.json', import.meta.url)), 'utf8')
	);
	assert.deepEqual(Object.keys(licenses).sort(), required.sort());
});
