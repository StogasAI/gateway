import assert from 'node:assert/strict';
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { bom } from './sbom.mjs';

const release = { tag: 'v1.2.3', commit: 'c'.repeat(40), time: '1790000000' };
const pins = JSON.parse(
	readFileSync(fileURLToPath(new URL('../pins.lock.json', import.meta.url)))
).releaseSources;
const upstream = 'e'.repeat(40);
const hex = (digit) => digit.repeat(64);

const crate = (name, version, license, authors = [], path = false) => ({
	name,
	version,
	source: path ? null : 'registry+https://github.com/rust-lang/crates.io-index',
	license,
	authors
});

// The build's report of one Rust build: its tree of linked crates, lock, crate metadata and
// toolchain.
function cargo(crates, packages) {
	const registry = packages.filter(({ source }) => source);
	return {
		crates: `${crates.join('\n')}\n`,
		'Cargo.lock': registry
			.map(
				({ name, version, source }) =>
					`[[package]]\nname = "${name}"\nversion = "${version}"\nsource = "${source}"\nchecksum = "${hex(name.length.toString(16))}"\n`
			)
			.join('\n'),
		'metadata.json': JSON.stringify({ packages }),
		toolchain: 'rust 1.98.1\ngcc 14.3.0\nglibc 2.41\n'
	};
}

const goProgram = (file, main, deps) =>
	[
		`/tmp/guix-build/work/rootfs/${file}: go1.27.5`,
		`\tpath\tgithub.com/maximhq/bifrost/transports/cmd/${main}`,
		'\tmod\tgithub.com/maximhq/bifrost/transports\t(devel)\t',
		...deps,
		'\tbuild\t-buildmode=exe'
	].join('\n');

const built = {
	cargo: {
		'ntpd-rs': cargo(
			[
				'0ntpd v1.9.0 (/tmp/guix-build/source/ntpd)',
				'1ntp-proto v1.9.0 (/tmp/guix-build/source/ntp-proto)',
				'2digest v0.10.7',
				'3generic-array v0.14.7',
				'1digest v0.10.7 (*)',
				'1libc v0.2.191'
			],
			[
				crate('ntpd', '1.9.0', 'Apache-2.0 OR MIT', [], true),
				crate('ntp-proto', '1.9.0', 'Apache-2.0 OR MIT', [], true),
				crate('digest', '0.10.7', 'MIT/Apache-2.0', ['RustCrypto Developers']),
				crate('generic-array', '0.14.7', 'MIT', ['Bartłomiej Kamiński <fizyk20@gmail.com>']),
				crate('libc', '0.2.191', 'MIT OR Apache-2.0', ['The Rust Project Developers']),
				// The lock and the metadata also name crates that the program does not link.
				crate('tokio', '1.50.0', 'MIT')
			]
		),
		pdftext: cargo(
			['0stogas-pdftext v0.0.0 (/tmp/guix-build/source)', '1libc v0.2.191'],
			[
				crate('stogas-pdftext', '0.0.0', 'Apache-2.0', [], true),
				crate('libc', '0.2.191', 'MIT OR Apache-2.0', ['The Rust Project Developers'])
			]
		),
		'stogas-verifier': cargo(
			[
				'0stogas-ffi v0.1.0-alpha.18 (/tmp/guix-build/source/crates/ffi)',
				'1stogas-core v0.1.0-alpha.18 (/tmp/guix-build/source/crates/core)',
				'2wasi v0.14.7+wasi-0.2.4'
			],
			[
				crate('stogas-ffi', '0.1.0-alpha.18', 'Apache-2.0', [], true),
				crate('stogas-core', '0.1.0-alpha.18', 'Apache-2.0', [], true),
				crate('wasi', '0.14.7+wasi-0.2.4', 'Apache-2.0 WITH LLVM-exception')
			]
		)
	},
	edk2: {
		'compiled-sources': [
			'Build/AmdSev/RELEASE_GCC/X64/OvmfPkg/AutoGen.c',
			'CryptoPkg/Library/OpensslLib/openssl/crypto/sha/sha256.c',
			'MdeModulePkg/Library/LzmaCustomDecompressLib/Sdk/C/LzmaDec.c',
			'MdePkg/Library/BaseLib/String.c',
			''
		].join('\n'),
		gitmodules: [
			'[submodule "CryptoPkg/Library/OpensslLib/openssl"]',
			'\tpath = CryptoPkg/Library/OpensslLib/openssl',
			'\turl = https://github.com/openssl/openssl',
			'[submodule "MdeModulePkg/Library/BrotliCustomDecompressLib/brotli"]',
			'\tpath = MdeModulePkg/Library/BrotliCustomDecompressLib/brotli',
			'\turl = https://github.com/google/brotli',
			''
		].join('\n'),
		openssl: 'MAJOR=3\nMINOR=5\nPATCH=7\nPRE_RELEASE_TAG=\nBUILD_METADATA=\n',
		'lzma-sdk': '#define MY_VERSION_NUMBERS  "19.00"\n'
	},
	'gateway-link': { gcc: '16.2.0', glibc: '2.41' },
	programs: {
		init: {
			sha256: hex('1'),
			go: goProgram('init', 'stogas-gateway-init', ['\tdep\tgolang.org/x/sys\tv0.50.0\t'])
		},
		'stogas/gateway.init': {
			sha256: hex('2'),
			go: goProgram('stogas/gateway.init', 'stogas-gateway', [
				'\tdep\tgithub.com/google/uuid\tv1.6.0\t',
				'\tdep\tgithub.com/mark3labs/mcp-go\tv1.5.0',
				'\t=>\tgithub.com/maximhq/mcp-go\tv0.0.0-20261201222051-03f9d89f8289\t',
				'\tdep\tgithub.com/maximhq/bifrost/core\tv1.5.21',
				'\t=>\t../core\t(devel)\t',
				'\tdep\tgolang.org/x/sys\tv0.50.0\t',
				'\tdep\texample.com/old\tv2.0.0+incompatible\t'
			])
		},
		'stogas/ntp-daemon': { sha256: hex('3') },
		'stogas/pdftext': { sha256: hex('4') }
	}
};

function fixture(t, change = (value) => value) {
	const root = mkdtempSync(join(tmpdir(), 'sbom-'));
	t.after(() => rmSync(root, { recursive: true, force: true }));
	const write = (path, text) => {
		mkdirSync(dirname(join(root, path)), { recursive: true });
		writeFileSync(join(root, path), text);
	};
	cpSync(
		fileURLToPath(new URL('../pins.lock.json', import.meta.url)),
		join(root, 'source/stogas/release/pins.lock.json')
	);
	write(
		'source/stogas/release/go-licenses.json',
		JSON.stringify({
			'example.com/old': 'MIT',
			'github.com/google/uuid': 'BSD-3-Clause',
			'github.com/maximhq/bifrost/core': 'Apache-2.0',
			'github.com/maximhq/mcp-go': 'MIT',
			'golang.org/x/sys': 'BSD-3-Clause'
		})
	);
	write('source/stogas/upstream-sync.lock', `${upstream}\n`);
	write(
		'source/transports/go.sum',
		[
			'example.com/old v2.0.0+incompatible h1:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=',
			'github.com/google/uuid v1.6.0 h1:NIvaJDMOsjHA8n1jAhLSgzrAzy1Hgr+hNrb57e+94F0=',
			'github.com/google/uuid v1.6.0/go.mod h1:TIyPZe4MgqvfeYDBFedMoGGpEw/LqOeaOT+nhxU+yHo=',
			'github.com/maximhq/mcp-go v0.0.0-20261201222051-03f9d89f8289 h1:ISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+P0A=',
			'golang.org/x/sys v0.50.0 h1:QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8=',
			''
		].join('\n')
	);
	write(
		'result/release-manifest.json',
		JSON.stringify({
			artifacts: { 'gateway.igvm': { sha256: hex('a') } },
			build: {
				kernel_version: '6.18.67',
				linux_bz_image_sha256: hex('b'),
				ovmf_sha256: hex('c'),
				systemd_stub_sha256: hex('d')
			}
		})
	);
	write('result/bom.json', JSON.stringify(change(structuredClone(built))));
	return [join(root, 'source'), join(root, 'result')];
}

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

	// The producer: Cargo.toml's authors, the producer of a build's own crates, or nobody known.
	assert.deepEqual(components['pkg:cargo/generic-array@0.14.7'].authors, [
		{ name: 'Bartłomiej Kamiński', email: 'fizyk20@gmail.com' }
	]);
	assert.deepEqual(components[ntpProto].manufacturer, { name: 'Tweede golf' });
	assert.deepEqual(components[pdftext].manufacturer, { name: 'Stogas LLC' });
	assert.equal(components['pkg:golang/github.com/google/uuid@v1.6.0'].manufacturer, undefined);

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
