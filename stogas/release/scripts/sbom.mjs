#!/usr/bin/env node
// Writes the CycloneDX bill of materials of a release from its source and its Guix build: the parts
// of the image, the crates and Go modules that each program links, and the standard libraries, C
// library and compiler runtime in each program. Its fields are those of the 2026 minimum elements
// that CISA and its partners published. A field whose value is unknown is left out.
import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { basename, join, relative, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

// The company, which the file names as its author and as the gateway's producer.
export const STOGAS = { name: 'Stogas LLC', url: ['https://stogas.ai'] };
const CRATES_IO = 'registry+https://github.com/rust-lang/crates.io-index';

// The programs in the image, by their path in the initramfs. Each is a Go program, or the Rust
// build whose root crate is the program. The gateway also links the verifier's Rust library.
const PROGRAMS = {
	init: { go: true },
	'stogas/gateway.init': { go: true, links: 'stogas-verifier' },
	'stogas/ntp-daemon': { cargo: 'ntpd-rs' },
	'stogas/pdftext': { cargo: 'pdftext' }
};

// The repository and producer of the crates that each Rust build compiles from its own source.
const CARGO = {
	'ntpd-rs': {
		repository: 'https://github.com/pendulum-project/ntpd-rs',
		pin: 'ntpdRs',
		producer: 'Tweede golf'
	},
	pdftext: { repository: 'https://github.com/StogasAI/gateway', producer: STOGAS },
	'stogas-verifier': {
		repository: 'https://github.com/StogasAI/stogas',
		pin: 'stogasVerifier',
		producer: STOGAS
	}
};

const cpe = (product, version) => `cpe:2.3:${product}:${version}:*:*:*:*:*:*:*`;

// A package URL escapes the `+` of a version such as a crate's build metadata.
const purlVersion = (version) => encodeURIComponent(version);

// The version 5 UUID of a URL, from the namespace that RFC 9562 gives URLs. A package URL is one.
function urlUuid(url) {
	const namespace = Buffer.from('6ba7b8119dad11d180b400c04fd430c8', 'hex');
	const hash = createHash('sha1').update(namespace).update(url).digest();
	hash[6] = (hash[6] & 0x0f) | 0x50;
	hash[8] = (hash[8] & 0x3f) | 0x80;
	return hash.toString('hex', 0, 16).replace(/^(.{8})(.{4})(.{4})(.{4})/, '$1-$2-$3-$4-');
}

function sameKeys(table, names, label) {
	const known = Object.keys(table).sort().join(' ');
	const found = [...names].sort().join(' ');
	if (known !== found)
		throw new Error(`sbom.mjs names ${label} ${known}; the release has ${found}`);
}

function component(type, name, version, purl, fields = {}) {
	const { manufacturer, authors, sha256, sha512, license, cpe: id, pedigree, repository } = fields;
	const hashes = Object.entries({ 'SHA-256': sha256, 'SHA-512': sha512 })
		.filter(([, content]) => content)
		.map(([alg, content]) => ({ alg, content }));
	return {
		type,
		'bom-ref': purl,
		// A producer is a name, or an entity with a website.
		...(manufacturer && {
			manufacturer: typeof manufacturer === 'string' ? { name: manufacturer } : manufacturer
		}),
		...(authors?.length && { authors }),
		name,
		version,
		...(hashes.length && { hashes }),
		...(license && { licenses: [{ expression: license, acknowledgement: 'declared' }] }),
		...(id && { cpe: id }),
		purl,
		...(pedigree && { pedigree }),
		...(hosted(repository) && { externalReferences: [{ type: 'vcs', url: repository }] })
	};
}

const toolchain = {
	glibc: (version) =>
		component('library', 'glibc', version, `pkg:generic/glibc@${version}`, {
			manufacturer: 'GNU Project',
			license: 'LGPL-2.1-or-later',
			cpe: cpe('a:gnu:glibc', version)
		}),
	// The compiler's runtime library, which the linker adds to every program.
	gcc: (version) =>
		component('library', 'gcc', version, `pkg:generic/gcc@${version}`, {
			manufacturer: 'GNU Project',
			license: 'GPL-3.0-or-later WITH GCC-exception-3.1',
			cpe: cpe('a:gnu:gcc', version)
		}),
	go: (version) =>
		component('library', 'stdlib', version, `pkg:golang/stdlib@${version}`, {
			manufacturer: 'Go project',
			license: 'BSD-3-Clause',
			cpe: cpe('a:golang:go', version)
		}),
	// Its Unicode tables are under the Unicode License, the rest under either license.
	rust: (version) =>
		component('library', 'rust', version, `pkg:generic/rust@${version}`, {
			manufacturer: 'Rust project',
			license: '(MIT OR Apache-2.0) AND Unicode-3.0',
			cpe: cpe('a:rust-lang:rust', version)
		})
};

// Cargo.toml names each author as "Name <email>".
const cargoAuthors = (authors) =>
	authors
		.map((author) => {
			const [, name, email] = author.trim().match(/^(.*?)\s*(?:<([^>]*)>)?$/);
			return { ...(name && { name }), ...(email && { email }) };
		})
		.filter(({ name, email }) => name || email);

// Code hosts that give each account a path of its own, under which it keeps its repositories.
const CODE_HOSTS = new Set([
	'bitbucket.org',
	'codeberg.org',
	'git.sr.ht',
	'github.com',
	'gitlab.com',
	'hg.sr.ht'
]);

// The URL of an address that names a host, such as a repository's, or nothing.
function hosted(address) {
	const url = URL.canParse(address) && new URL(address);
	return url?.hostname ? url : undefined;
}

// The producer of a component whose package names none, which the 2026 minimum elements ask for
// as the project or organization that maintains it. It is the account that holds the source at
// ADDRESS on a code host, or else the domain that serves it.
function holder(address) {
	const { hostname, pathname } = hosted(address) ?? {};
	if (!hostname) return undefined;
	if (!CODE_HOSTS.has(hostname)) return { name: hostname, url: [`https://${hostname}`] };
	const [, account] = pathname.split('/');
	return account ? { name: account, url: [`https://${hostname}/${account}`] } : undefined;
}

export function bom(sourceRoot, resultRoot, { tag, commit, time, verifierSnapshot = false }) {
	const source = (path) => readFileSync(join(sourceRoot, path), 'utf8');
	const result = (path) => JSON.parse(readFileSync(join(resultRoot, path), 'utf8'));
	const pins = JSON.parse(source('stogas/release/pins.lock.json')).releaseSources;
	const goLicenses = JSON.parse(source('stogas/release/go-licenses.json'));
	const manifest = result('release-manifest.json');
	const built = result('bom.json');
	sameKeys(PROGRAMS, Object.keys(built.programs), 'the programs');
	sameKeys(CARGO, Object.keys(built.cargo), 'the Rust builds');

	const components = new Map();
	// The dependencies of each component whose dependencies the build records: the image, the
	// programs and their crates. Go records which modules a program links, but not which module
	// uses which, and nothing names what the kernel and the toolchains' libraries took from other
	// projects.
	const graph = new Map();
	const add = (item, { recorded = false } = {}) => {
		const ref = item['bom-ref'];
		if (!components.has(ref)) components.set(ref, item);
		if (recorded && !graph.has(ref)) graph.set(ref, new Set());
		return ref;
	};
	const depend = (from, ...to) => {
		const dependencies = graph.get(from) ?? new Set();
		for (const ref of to) dependencies.add(ref);
		graph.set(from, dependencies);
	};

	const gateway = `pkg:github/stogasai/gateway@${commit}`;
	const { sha256, sha512 } = manifest.artifacts['gateway.igvm'];
	const root = component('application', 'stogas-gateway', tag, gateway, {
		manufacturer: STOGAS,
		sha256,
		sha512,
		license: 'Apache-2.0'
	});

	const kernel = manifest.build.kernel_version;
	// Guix builds GNU Linux-libre, which is Linux without its non-free firmware. Grype and Trivy
	// read an operating-system component as the Linux distribution and look up no vulnerabilities
	// for it, so the kernel is a library, as Syft lists kernels.
	const linux = add(
		component('library', 'linux-libre', kernel, `pkg:generic/linux-libre@${kernel}`, {
			manufacturer: 'Free Software Foundation Latin America',
			sha512: manifest.build.linux_bz_image_sha512,
			license: 'GPL-2.0-only WITH Linux-syscall-note',
			cpe: cpe('o:linux:linux_kernel', kernel)
		})
	);
	depend(gateway, linux);

	// Each crate that a Rust build links, from Cargo's tree of the build, with the edges of the tree.
	// The root crate of a program is the program, and PROGRAM is the program's SHA-512.
	function cargoBuild(name, program) {
		const files = built.cargo[name];
		const { repository, pin, producer } = CARGO[name];
		const at =
			pin === 'stogasVerifier' && verifierSnapshot ? undefined : pin ? pins[pin].commit : commit;
		// A crate from the build's own tree names the commit of that tree, unless a staging build
		// captured a working tree instead.
		const vcs = at
			? `?vcs_url=${encodeURIComponent(`git+${repository}@${at}`).replace(/%2F/g, '/').replace(/%3A/g, ':')}`
			: '';
		const checksums = new Map(
			files['Cargo.lock']
				.split('[[package]]\n')
				.slice(1)
				.map((block) => {
					const field = (key) => block.match(new RegExp(`^${key} = "(.*)"$`, 'm'))?.[1];
					return [`${field('name')}@${field('version')}@${field('source')}`, field('checksum')];
				})
		);
		const metadata = new Map(
			JSON.parse(files['metadata.json']).packages.map((crate) => [
				`${crate.name}@${crate.version}@${crate.source}`,
				crate
			])
		);
		const versions = Object.fromEntries(
			files.toolchain
				.trim()
				.split('\n')
				.map((line) => line.split(' '))
		);
		const parents = [];
		for (const line of files.crates.trim().split('\n')) {
			// Cargo marks a crate whose dependencies it printed earlier in the tree.
			const shared = line.endsWith(' (*)');
			const [, depth, crate, version, path] = (shared ? line.slice(0, -4) : line).match(
				/^(\d+)(\S+) v(\S+)(?: \((.+)\))?$/
			);
			if (path && !path.startsWith('/'))
				throw new Error(`${name} links ${crate} from ${path}, which sbom.mjs does not describe`);
			const about = metadata.get(`${crate}@${version}@${path ? null : CRATES_IO}`);
			const authors = cargoAuthors(about.authors);
			const top = depth === '0';
			const ref = add(
				component(
					top && program ? 'application' : 'library',
					crate,
					version,
					`pkg:cargo/${crate}@${purlVersion(version)}${path ? vcs : ''}`,
					{
						...(path
							? { manufacturer: producer }
							: authors.length
								? { authors }
								: { manufacturer: holder(about.repository) }),
						repository: path ? repository : about.repository,
						// Cargo.lock holds the SHA-256 of each crate's archive.
						...(top
							? { sha512: program }
							: !path && { sha256: checksums.get(`${crate}@${version}@${CRATES_IO}`) }),
						// Old crates separate alternatives with a slash.
						license: about.license?.replace(/\s*\/\s*/g, ' OR ')
					}
				),
				{ recorded: true }
			);
			parents[depth] = ref;
			if (top) depend(ref, add(toolchain.rust(versions.rust)));
			else depend(parents[depth - 1], ref);
		}
		return { root: parents[0], versions };
	}

	// go.sum holds each module's SHA-256 as base64. CycloneDX takes hexadecimal.
	const sums = new Map(
		[...source('transports/go.sum').matchAll(/^(\S+) (\S+) h1:(\S+)$/gm)].map(
			([, path, version, sum]) => [`${path} ${version}`, Buffer.from(sum, 'base64').toString('hex')]
		)
	);

	// A module that a Go program links, as the build information in the program names it.
	function goModule(path, version, replacement) {
		const local = replacement?.version === '(devel)';
		if (local) {
			const directory = relative(sourceRoot, resolve(sourceRoot, 'transports', replacement.path));
			// core/ is the gateway's copy of Bifrost core, and upstream-sync.lock names the upstream
			// commit that it last merged.
			if (directory === 'core') {
				const upstream = source('stogas/upstream-sync.lock').trim();
				return component('library', path, tag, `${gateway}#core`, {
					manufacturer: STOGAS,
					license: goLicenses[path],
					pedigree: {
						ancestors: [
							{
								type: 'library',
								name: path,
								version: upstream,
								purl: `pkg:github/maximhq/bifrost@${upstream}#core`
							}
						]
					}
				});
			}
			// Only a staging build replaces a module, the verifier's, with a directory, which holds a
			// captured working tree.
			if (!directory.startsWith('..'))
				throw new Error(`the gateway links ${directory}, which sbom.mjs does not describe`);
		} else if (replacement) {
			[path, version] = [replacement.path, replacement.version];
		}
		if (!goLicenses[path])
			throw new Error(`stogas/release/go-licenses.json names no license for ${path}`);
		const sha256 = local ? undefined : sums.get(`${path} ${version}`);
		if (!local && !sha256) throw new Error(`transports/go.sum has no hash for ${path} ${version}`);
		return component('library', path, version, `pkg:golang/${path}@${purlVersion(version)}`, {
			// A module's path starts with the domain, and on a code host the account, that holds it.
			manufacturer: path.startsWith('github.com/StogasAI/') ? STOGAS : holder(`https://${path}`),
			sha256,
			license: goLicenses[path]
		});
	}

	function goProgram(file, sha512) {
		const [header, ...lines] = built.programs[file].go.split('\n');
		const fields = lines.map((line) => line.split('\t').slice(1));
		const [, main] = fields.find(([kind]) => kind === 'path');
		const [, module] = fields.find(([kind]) => kind === 'mod');
		const name = main.slice(main.lastIndexOf('/') + 1);
		const ref = add(
			component('application', name, tag, `${gateway}#transports${main.slice(module.length)}`, {
				manufacturer: STOGAS,
				sha512,
				license: 'Apache-2.0'
			}),
			{ recorded: true }
		);
		depend(ref, add(toolchain.go(header.match(/: go(\S+)$/)[1])));
		fields.forEach(([kind, path, version], index) => {
			if (kind !== 'dep') return;
			const [next, replacementPath, replacementVersion] = fields[index + 1] ?? [];
			const replacement =
				next === '=>' ? { path: replacementPath, version: replacementVersion } : undefined;
			depend(ref, add(goModule(path, version, replacement)));
		});
		return ref;
	}

	for (const [file, { go, links, cargo }] of Object.entries(PROGRAMS)) {
		const { sha512 } = built.programs[file];
		if (go) {
			const ref = goProgram(file, sha512);
			if (links) {
				const library = cargoBuild(links);
				const { gcc, glibc } = built['gateway-link'];
				depend(ref, library.root, add(toolchain.glibc(glibc)), add(toolchain.gcc(gcc)));
			}
			depend(gateway, ref);
		} else {
			const { root: ref, versions } = cargoBuild(cargo, sha512);
			depend(ref, add(toolchain.glibc(versions.glibc)), add(toolchain.gcc(versions.gcc)));
			depend(gateway, ref);
		}
	}

	const sorted = (refs) => [...refs].sort();
	return {
		bomFormat: 'CycloneDX',
		specVersion: '1.6',
		// CycloneDX recommends a serial number. One that names the release stays the same when the
		// tag is built again.
		serialNumber: `urn:uuid:${urlUuid(`pkg:github/stogasai/gateway@${tag}`)}`,
		version: 1,
		metadata: {
			timestamp: new Date(time * 1000).toISOString(),
			// The file describes what the build compiled.
			lifecycles: [{ phase: 'build' }],
			tools: {
				components: [{ type: 'application', name: 'Stogas Gateway release tools', version: tag }]
			},
			// The file's author. CycloneDX names an organization here, and tools that check for
			// an author read `authors`.
			authors: [{ name: STOGAS.name }],
			manufacturer: STOGAS,
			supplier: STOGAS,
			component: root,
			// Anyone may reuse the file itself.
			licenses: [{ license: { id: 'CC0-1.0' } }]
		},
		components: sorted(components.keys()).map((ref) => components.get(ref)),
		dependencies: sorted(graph.keys()).map((ref) => ({ ref, dependsOn: sorted(graph.get(ref)) })),
		compositions: [
			{ aggregate: 'complete', dependencies: sorted(graph.keys()) },
			{
				aggregate: 'unknown',
				dependencies: sorted([...components.keys()].filter((ref) => !graph.has(ref)))
			}
		]
	};
}

/** Run a script that writes a file of the release from its source and its Guix build. */
export function cli(url, write) {
	if (!process.argv[1] || url !== pathToFileURL(resolve(process.argv[1])).href) return;
	const [sourceRoot, resultRoot] = process.argv.slice(2);
	const {
		STOGAS_RELEASE_TAG: tag,
		STOGAS_RELEASE_COMMIT: commit,
		STOGAS_RELEASE_TIME: time,
		STOGAS_VERIFIER_SOURCE: verifierSource
	} = process.env;
	if (
		process.argv.length !== 4 ||
		!existsSync(sourceRoot) ||
		!existsSync(resultRoot) ||
		!tag ||
		!commit ||
		!time
	)
		throw new Error(
			`usage: STOGAS_RELEASE_TAG, STOGAS_RELEASE_COMMIT and STOGAS_RELEASE_TIME set; ${basename(process.argv[1])} <gateway-source> <guix-result>`
		);
	process.stdout.write(
		write(resolve(sourceRoot), resolve(resultRoot), {
			tag,
			commit,
			time,
			verifierSnapshot: Boolean(verifierSource)
		})
	);
}

cli(import.meta.url, (...release) => `${JSON.stringify(bom(...release), null, 2)}\n`);
