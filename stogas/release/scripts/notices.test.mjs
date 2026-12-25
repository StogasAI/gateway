import assert from 'node:assert/strict';
import { test } from 'node:test';
import { notices } from './notices.mjs';
import { fixture, release } from './release-fixture.mjs';

// Each license text with the components that ship it, as the file prints them.
function holders(text) {
	const [, ...groups] = text.split(`\n${'='.repeat(100)}\n`);
	return Object.fromEntries(
		groups.map((group) => {
			const [names, body] = group.split('\n\n');
			return [body.trimEnd(), names.replaceAll('\n', ' ')];
		})
	);
}

test('the notices hold the license texts of each component that the image holds', (t) => {
	const text = notices(...fixture(t), release);
	// The MPL, as the GPL, asks that a reader learns where the source code is.
	assert.ok(
		text
			.replaceAll('\n', ' ')
			.includes(
				'The source code of the Go modules is at https://proxy.golang.org and that of the Rust crates at https://crates.io, under these names and versions. gpl-source.tar, beside the image in each release, holds the source code of glibc 2.41 and linux 6.18.67.'
			)
	);
	assert.match(text, /^digest 0\.10\.7 {2,}MIT OR Apache-2\.0$/m);
	assert.match(text, /^rust 1\.98\.1 {2,}\(MIT OR Apache-2\.0\) AND Unicode-3\.0$/m);
	// The release's LICENSE and NOTICE cover the gateway, Bifrost core and the Stogas libraries.
	assert.doesNotMatch(text, /stogas-|bifrost/);

	assert.deepEqual(holders(text), {
		// Copies of one text that differ in line breaks, and the Apache License for a crate without
		// a license file of its own, which offers it.
		'Apache License\n  2.0': 'digest 0.10.7, libc 0.2.191, rust 1.98.1, wasi 0.14.7+wasi-0.2.4',
		'BSD\nGoogle': 'github.com/google/uuid v1.6.0',
		'GCC Runtime Library Exception': 'gcc 14.3.0, gcc 16.2.0',
		'GPL-2.0': 'linux 6.18.67',
		'GPL-3.0': 'gcc 14.3.0, gcc 16.2.0',
		'Go BSD': 'golang.org/x/sys v0.50.0, stdlib 1.27.5',
		'LGPL-2.1': 'glibc 2.41',
		'Linux COPYING': 'linux 6.18.67',
		'MIT\nBartłomiej Kamiński': 'generic-array 0.14.7',
		'MIT\nRustCrypto': 'digest 0.10.7',
		'MIT\nlibc': 'libc 0.2.191',
		// A replaced module's files are under the path that the code imports.
		'MIT\nmcp-go': 'github.com/maximhq/mcp-go v0.0.0-20261201222051-03f9d89f8289',
		'MIT\nntpd-rs': 'ntp-proto 1.9.0, ntpd 1.9.0',
		'MIT\nold': 'example.com/old v2.0.0+incompatible',
		'UNICODE LICENSE V3': 'rust 1.98.1',
		'glibc notices': 'glibc 2.41',
		'ntpd-rs': 'ntp-proto 1.9.0, ntpd 1.9.0'
	});
});

test('a component without a license file that offers no Apache License stops the build', (t) => {
	const paths = fixture(t, (value) => {
		value.crates['generic-array@0.14.7'] = {};
		return value;
	});
	assert.throws(() => notices(...paths, release), /generic-array 0\.14\.7 ships no license file/);
});

test('the image holds nothing under the GPL or LGPL whose source the release lacks', (t) => {
	const paths = fixture(t, (value) => {
		value['gpl-source'] = value['gpl-source'].filter((file) => !file.startsWith('glibc-'));
		return value;
	});
	assert.throws(() => notices(...paths, release), /gpl-source\.tar holds no source of glibc 2\.41/);
});
