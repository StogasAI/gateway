// The source and Guix build of a release that sbom.test.mjs and licenses.test.mjs read.
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

export const release = { tag: 'v1.2.3', commit: 'c'.repeat(40), time: '1790000000' };
export const pins = JSON.parse(
	readFileSync(fileURLToPath(new URL('../pins.lock.json', import.meta.url)))
).releaseSources;
export const upstream = 'e'.repeat(40);
export const hex = (digit, length = 64) => digit.repeat(length);

const crate = (name, version, license, { authors = [], path = false, repository } = {}) => ({
	name,
	version,
	source: path ? null : 'registry+https://github.com/rust-lang/crates.io-index',
	license,
	authors,
	repository
});

const libc = crate('libc', '0.2.191', 'MIT OR Apache-2.0', {
	authors: ['The Rust Project Developers'],
	repository: 'https://github.com/rust-lang/libc'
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
				crate('ntpd', '1.9.0', 'Apache-2.0 OR MIT', { path: true }),
				crate('ntp-proto', '1.9.0', 'Apache-2.0 OR MIT', { path: true }),
				crate('digest', '0.10.7', 'MIT/Apache-2.0', {
					authors: ['RustCrypto Developers'],
					repository: 'https://github.com/RustCrypto/traits'
				}),
				crate('generic-array', '0.14.7', 'MIT', {
					authors: ['Bartłomiej Kamiński <fizyk20@gmail.com>'],
					repository: 'https://github.com/fizyk20/generic-array.git'
				}),
				libc,
				// The lock and the metadata also name crates that the program does not link.
				crate('tokio', '1.50.0', 'MIT')
			]
		),
		pdftext: cargo(
			['0stogas-pdftext v0.0.0 (/tmp/guix-build/source)', '1libc v0.2.191'],
			[crate('stogas-pdftext', '0.0.0', 'Apache-2.0', { path: true }), libc]
		),
		'stogas-verifier': cargo(
			[
				'0stogas-ffi v0.1.0-alpha.18 (/tmp/guix-build/source/crates/ffi)',
				'1stogas-core v0.1.0-alpha.18 (/tmp/guix-build/source/crates/core)',
				'2wasi v0.14.7+wasi-0.2.4'
			],
			[
				crate('stogas-ffi', '0.1.0-alpha.18', 'Apache-2.0', { path: true }),
				crate('stogas-core', '0.1.0-alpha.18', 'Apache-2.0', { path: true }),
				// A crate whose Cargo.toml names no author.
				crate('wasi', '0.14.7+wasi-0.2.4', 'Apache-2.0 WITH LLVM-exception', {
					repository: 'https://github.com/bytecodealliance/wasi-rs'
				})
			]
		)
	},
	'gateway-link': { gcc: '16.2.0', glibc: '2.41' },
	kernel: { sha512: hex('b', 128), version: '6.18.67' },
	crates: {
		'digest@0.10.7': {
			'LICENSE-APACHE': 'Apache License\n  2.0',
			'LICENSE-MIT': 'MIT\nRustCrypto'
		},
		'generic-array@0.14.7': { LICENSE: 'MIT\nBartłomiej Kamiński' },
		'libc@0.2.191': { 'LICENSE-APACHE': 'Apache License 2.0', 'LICENSE-MIT': 'MIT\nlibc' },
		'ntp-proto@1.9.0': { COPYRIGHT: 'ntpd-rs', 'LICENSE-MIT': 'MIT\nntpd-rs' },
		'ntpd@1.9.0': { COPYRIGHT: 'ntpd-rs', 'LICENSE-MIT': 'MIT\nntpd-rs' },
		'stogas-core@0.1.0-alpha.18': {},
		'stogas-ffi@0.1.0-alpha.18': {},
		'stogas-pdftext@0.0.0': {},
		// A crate whose package holds no license file.
		'wasi@0.14.7+wasi-0.2.4': {}
	},
	licenses: {
		gcc: { COPYING3: 'GPL-3.0', 'COPYING.RUNTIME': 'GCC Runtime Library Exception' },
		glibc: { 'COPYING.LIB': 'LGPL-2.1', LICENSES: 'glibc notices' },
		linux: { COPYING: 'Linux COPYING', 'LICENSES/preferred/GPL-2.0': 'GPL-2.0' },
		rust: { 'Apache-2.0.txt': 'Apache License 2.0', 'Unicode-3.0.txt': 'UNICODE LICENSE V3' },
		stdlib: { LICENSE: 'Go BSD' }
	},
	'gpl-source': ['glibc-2.41.tar.xz', 'linux-6.18.67.tar.xz'],
	programs: {
		init: {
			sha512: hex('1', 128),
			go: goProgram('init', 'stogas-gateway-init', ['\tdep\tgolang.org/x/sys\tv0.50.0\t'])
		},
		'stogas/gateway.init': {
			sha512: hex('2', 128),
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
		'stogas/ntp-daemon': { sha512: hex('3', 128) },
		'stogas/pdftext': { sha512: hex('4', 128) }
	}
};

export function fixture(t, change = (value) => value) {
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
	write('source/LICENSE', 'Apache License 2.0\nBifrost');
	write('source/NOTICE', 'Stogas Gateway\nBifrost');
	write(
		'source/transports/vendor/modules.txt',
		[
			'# example.com/old v2.0.0+incompatible',
			'# github.com/google/uuid v1.6.0',
			'## explicit; go 1.18',
			'github.com/google/uuid',
			'# github.com/mark3labs/mcp-go v1.5.0 => github.com/maximhq/mcp-go v0.0.0-20261201222051-03f9d89f8289',
			'# github.com/maximhq/bifrost/core v1.5.21 => ../core',
			'# golang.org/x/sys v0.50.0',
			''
		].join('\n')
	);
	write('source/transports/vendor/example.com/old/COPYING', 'MIT\nold');
	write('source/transports/vendor/github.com/google/uuid/LICENSE', 'BSD\nGoogle');
	write('source/transports/vendor/github.com/google/uuid/README.md', 'not a license');
	write('source/transports/vendor/github.com/mark3labs/mcp-go/LICENSE', 'MIT\nmcp-go');
	write('source/transports/vendor/golang.org/x/sys/LICENSE', 'Go BSD');
	write('source/transports/vendor/golang.org/x/sys/PATENTS', 'Go patents');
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
		JSON.stringify({ artifacts: { 'gateway.igvm': { sha512: hex('c', 128) } } })
	);
	write('result/bom.json', JSON.stringify(change(structuredClone(built))));
	return [join(root, 'source'), join(root, 'result')];
}
