#!/usr/bin/env node
// Writes licenses.txt, the license and notice texts of each component that the release's bill of
// materials lists, the gateway included, each text once, after the components that ship it.
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { bom, cli } from './sbom.mjs';

// The license and notice files at the top of a package, by the names that Cargo and
// `go mod vendor` look for.
const LICENSE_FILE = /^(licen[cs]e|copying|copyright|notice|unlicense)([-_.].*)?$/i;
const RULE = '='.repeat(100);

const normalized = (text) =>
	text
		.split(/\r\n|\r|\n/)
		.map((line) => line.trimEnd())
		.join('\n')
		.trim();

// Breaks the words into lines of at most 100 characters.
function wrap(words) {
	const lines = [];
	for (const word of words.split(' ')) {
		const last = lines.length - 1;
		if (last >= 0 && lines[last].length + 1 + word.length <= 100) lines[last] += ` ${word}`;
		else lines.push(word);
	}
	return lines;
}

// A component whose license is the GNU GPL, LGPL or AGPL needs its source beside the image, unless
// the exception for GCC's runtime library applies.
const needsSource = (license) => /GPL-/.test(license) && !/GCC-exception/.test(license);

// `go mod vendor` copies each module's license files into vendor/, under the path that the code
// imports, which modules.txt maps to the module that replaces it. A module that a directory replaces
// keeps its name.
function vendoredModules(sourceRoot) {
	const vendor = join(sourceRoot, 'transports/vendor');
	const modules = new Map();
	for (const [, path, version, replacement, replacementVersion] of readFileSync(
		join(vendor, 'modules.txt'),
		'utf8'
	).matchAll(/^# (\S+) (\S+)(?: => (\S+)(?: (\S+))?)?$/gm))
		modules.set(
			replacementVersion ? `${replacement}@${replacementVersion}` : `${path}@${version}`,
			join(vendor, path)
		);
	return modules;
}

function licenseFiles(directory, module) {
	if (!directory) throw new Error(`transports/vendor/modules.txt does not name ${module}`);
	return Object.fromEntries(
		readdirSync(directory)
			.filter((name) => LICENSE_FILE.test(name) && statSync(join(directory, name)).isFile())
			.sort()
			.map((name) => [name, readFileSync(join(directory, name), 'utf8')])
	);
}

export function licenses(sourceRoot, resultRoot, release) {
	const built = JSON.parse(readFileSync(join(resultRoot, 'bom.json'), 'utf8'));
	const modules = vendoredModules(sourceRoot);
	// The gateway's own files cover its programs and its copy of Bifrost core.
	const gateway = Object.fromEntries(
		['LICENSE', 'NOTICE'].map((name) => [name, readFileSync(join(sourceRoot, name), 'utf8')])
	);
	const crate = (name, version) => {
		const files = built.crates[`${name}@${version}`];
		if (!files) throw new Error(`bom.json names no license files of ${name} ${version}`);
		return files;
	};
	const apache = normalized(built.licenses.rust['Apache-2.0.txt']);
	const components = bom(sourceRoot, resultRoot, release)
		.components.map(({ name, version, purl, licenses }) => ({
			name: `${name} ${version}`,
			license: licenses?.[0].expression ?? '',
			files: purl.startsWith('pkg:github/')
				? gateway
				: purl.startsWith('pkg:cargo/')
					? crate(name, version)
					: purl.startsWith('pkg:golang/') && name !== 'stdlib'
						? licenseFiles(modules.get(`${name}@${version}`), `${name} ${version}`)
						: built.licenses[name]
		}))
		.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));

	const sources = components.filter(({ license }) => needsSource(license));
	for (const { name } of sources)
		if (!built['gpl-source'].some((file) => file.startsWith(`${name.replace(' ', '-')}.tar`)))
			throw new Error(`gpl-source.tar holds no source of ${name}`);

	const holders = new Map();
	for (const { name, license, files } of components) {
		let texts = Object.values(files ?? {}).map(normalized);
		// The Apache License names no copyright holder, so its text stands in for a package that
		// leaves its copy out.
		if (!texts.length && license.split(/[\s()]+/).includes('Apache-2.0')) texts = [apache];
		if (!texts.length) throw new Error(`${name} ships no license file`);
		// Copies of one license differ in line breaks and indentation, so the first component's
		// copy stands for the rest.
		for (const text of texts) {
			const key = text.split(/\s+/).join(' ');
			if (!holders.has(key)) holders.set(key, { text, names: [] });
			holders.get(key).names.push(name);
		}
	}

	const width = Math.max(...components.map(({ name }) => name.length)) + 3;
	const list = (names) =>
		names.length > 1 ? `${names.slice(0, -1).join(', ')} and ${names.at(-1)}` : names[0];
	const lines = [
		'Licenses of the Stogas Gateway image',
		'',
		...wrap(
			`The image includes the software below. The license and notice texts follow, each after the software that ships it. Our source code is at https://github.com/StogasAI, that of the other Go modules at https://proxy.golang.org, and that of the other Rust crates at https://crates.io, under these names and versions.${sources.length ? ` gpl-source.tar, beside the image in each release, holds that of ${list(sources.map(({ name }) => name))}.` : ''}`
		),
		'',
		...components.map(({ name, license }) => `${name.padEnd(width)}${license}`.trimEnd())
	];
	const groups = [...holders.values()].sort(
		(a, b) =>
			(a.names[0] > b.names[0]) - (a.names[0] < b.names[0]) || (a.text > b.text) - (a.text < b.text)
	);
	for (const { text, names } of groups) lines.push('', RULE, ...wrap(names.join(', ')), '', text);
	return `${lines.join('\n')}\n`;
}

cli(import.meta.url, licenses);
