#!/usr/bin/env node
// Adds the files beside the image to the release manifest that the Guix build wrote, so that the
// manifest names every file of a release with its hashes and size. No other list of them exists,
// because the release workflow, GitLab's proof and Stogas take the names from the manifest.
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const digest = (algorithm, bytes) => createHash(algorithm).update(bytes).digest('hex');
const FILES = ['LICENSE', 'NOTICE', 'THIRD-PARTY-NOTICES', 'gpl-source.tar', 'sbom.cdx.json'];

export function nameFiles(release) {
	const path = join(release, 'release-manifest.json');
	const manifest = JSON.parse(readFileSync(path, 'utf8'));
	for (const name of FILES) {
		const bytes = readFileSync(join(release, name));
		manifest.artifacts[name] = {
			sha256: digest('sha256', bytes),
			sha512: digest('sha512', bytes),
			size_bytes: bytes.length
		};
	}
	// The manifest is canonical JSON, whose keys are sorted.
	manifest.artifacts = Object.fromEntries(
		Object.entries(manifest.artifacts).sort(([a], [b]) => (a < b ? -1 : 1))
	);
	writeFileSync(path, `${JSON.stringify(manifest)}\n`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
	if (process.argv.length !== 3) throw new Error('usage: manifest.mjs <release-directory>');
	nameFiles(process.argv[2]);
}
