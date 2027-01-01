import assert from 'node:assert/strict';
import test from 'node:test';
import { inspectPolicy } from './node.mjs';

test('the JavaScript binding preserves Unicode and recovers after a rejected document', () => {
	assert.equal(inspectPolicy({ source: { version: 2 } }).error.status, 400);
	const source = { redaction: { literals: [{ values: ['Žmogus', '日本語', '🛰️'] }] } };
	const { effective } = inspectPolicy({ sources: [{ scope: 'organization', config: source }] });
	assert.deepEqual(
		new Set(effective.redactions[0].literals.map((item) => item.text)),
		new Set(['Žmogus', '日本語', '🛰️'])
	);
	const first = inspectPolicy({ source });
	assert.ok(!first.error);
	assert.deepEqual(inspectPolicy({ source }), first);
	assert.equal(inspectPolicy({ source, unknown: true }).error.status, 400);
	assert.equal(inspectPolicy({ source, operation: 'finish' }).error.status, 400);
	assert.deepEqual(inspectPolicy({ source }), first);
});

test('an error names the setting of a policy apart from what to write there', () => {
	const source = { rules: { night: { when: 'provider.id', output: { maxTokens: 1 } } } };
	const issue = {
		path: 'rules.night.when',
		message:
			"This returns a string, but a condition must be true or false, such as provider.id == 'openai'"
	};
	assert.deepEqual(inspectPolicy({ source }).error, {
		status: 400,
		message: `${issue.path}: ${issue.message}`,
		issue
	});
	// A request that is no inspection holds no policy that someone could correct.
	assert.equal(inspectPolicy({ source, unknown: true }).error.issue, undefined);
});

test('a stored source compiles as a gateway compiles it', () => {
	const stored = {
		rules: { r: { when: "model.id.matches('(?=x)')", input: { asciiOnly: true } } }
	};
	// Composition for display does not check the expressions of an unchanged source.
	assert.ok(!inspectPolicy({ sources: [{ scope: 'organization', config: stored }] }).error);
	assert.equal(inspectPolicy({ stored }).error.status, 400);
	assert.ok(inspectPolicy({ stored: { routing: { retries: 1 } } }).digest);
	assert.equal(inspectPolicy({ stored, edit: { scope: 'key' } }).error.status, 400);
});

test('opaque sections survive the memory bridge in their original order', () => {
	const envelope = (byte, length = 200_000) => ({
		version: 1,
		keyId: 'a'.repeat(128),
		salt: Buffer.alloc(32, byte).toString('base64url'),
		nonce: Buffer.alloc(12).toString('base64url'),
		blob: Buffer.alloc(length, byte).toString('base64url')
	});
	const sources = [
		{
			scope: 'organization',
			config: {}
		},
		...[1, 2, 1].map((byte, index) => ({
			scope: 'role',
			config: {
				routing: { filter: `model.id != 'blocked-${index}'` },
				// Inspection reports a policy's sections by name.
				...(index === 1 && { screening: { encrypted: envelope(6, 1000) } }),
				redaction: { encrypted: envelope(byte) },
				...(index === 1 && {
					textExtraction: { text: 'always' },
					instructions: { text: { encrypted: envelope(7, 1000) } },
					export: { encrypted: envelope(4, 1000) }
				})
			}
		})),
		// A value sealed inside a section keeps the readable values around it.
		{
			scope: 'member',
			config: {
				export: { destinations: [{ url: { encrypted: envelope(5, 1000) }, content: false }] }
			}
		},
		{ scope: 'key', config: {} }
	];
	for (let repeat = 0; repeat < 3; repeat++) {
		const result = inspectPolicy({ sources });
		assert.ok(!result.error);
		assert.deepEqual(
			result.effective.uncheckedSections.map((item) => [item.section, item.config]),
			[
				['redaction', { encrypted: envelope(1) }],
				['export', { encrypted: envelope(4, 1000) }],
				['instructions', { text: { encrypted: envelope(7, 1000) } }],
				['redaction', { encrypted: envelope(2) }],
				['screening', { encrypted: envelope(6, 1000) }],
				['redaction', { encrypted: envelope(1) }],
				['export', { destinations: [{ url: { encrypted: envelope(5, 1000) }, content: false }] }]
			]
		);
		assert.deepEqual(result.effective.textExtraction, { text: 'always' });
		result.effective.uncheckedSections[0].config.encrypted.blob = 'changed';
		assert.equal(sources[1].config.redaction.encrypted.blob, envelope(1).blob);
	}
});

test('the JavaScript binding returns combined policies and typed edit failures', () => {
	const sources = [
		{ scope: 'organization', config: { delegation: { keys: false } } },
		{ scope: 'key', id: 'key', config: { input: { asciiOnly: true } } }
	];
	const result = inspectPolicy({ sources });
	assert.equal(result.effective.input.asciiOnly, true);
	assert.equal(result.effective.delegation.keys, false);
	assert.equal(
		inspectPolicy({ sources, edit: { scope: 'key', id: 'key', previous: {} } }).error.status,
		403
	);
	const kept = inspectPolicy({
		sources,
		edit: { scope: 'key', id: 'key', previous: sources[1].config }
	});
	assert.deepEqual(kept.notes, [
		{ kind: 'kept', scope: 'organization', sections: ['input.asciiOnly'] }
	]);
});

test('conditional opaque rules preserve their source identity without retaining output aliases', () => {
	const envelope = (byte) => ({
		version: 1,
		keyId: 'b'.repeat(128),
		salt: Buffer.alloc(32, byte).toString('base64url'),
		nonce: Buffer.alloc(12).toString('base64url'),
		blob: Buffer.alloc(200_000, byte).toString('base64url')
	});
	const sources = [
		{
			scope: 'organization',
			config: {}
		},
		...[1, 2].map((byte) => ({
			scope: 'role',
			id: String(byte),
			config: {
				rules: {
					z_opaque: {
						when: "provider.id == 'openai'",
						textExtraction: { text: 'always' },
						redaction: { encrypted: envelope(byte) }
					},
					a_plain: { input: { asciiOnly: true } }
				}
			}
		})),
		{ scope: 'key', config: {} }
	];
	const first = inspectPolicy({ sources });
	assert.ok(!first.error);
	assert.deepEqual(
		first.effective.rules.map((rule) => [rule.policy.id, rule.name]),
		[
			['1', 'a_plain'],
			['1', 'z_opaque'],
			['2', 'a_plain'],
			['2', 'z_opaque']
		]
	);
	assert.deepEqual(
		first.effective.rules
			.filter((rule) => rule.name === 'z_opaque')
			.map(({ config }) => [config.textExtraction, config.redaction]),
		[1, 2].map((byte) => [{ text: 'always' }, { encrypted: envelope(byte) }])
	);
	first.effective.rules[1].config.redaction.encrypted.blob = 'changed';
	assert.equal(sources[1].config.rules.z_opaque.redaction.encrypted.blob, envelope(1).blob);
	assert.equal(inspectPolicy({ sources }).digest, first.digest);
	const changed = structuredClone(sources);
	changed[1].config.rules.z_opaque.redaction.encrypted.blob = envelope(3).blob;
	assert.notEqual(inspectPolicy({ sources: changed }).digest, first.digest);
});

test('a rule whose only setting is the default ordering shows in routing.sort, not in rules', () => {
	const envelope = (byte) => ({
		version: 1,
		keyId: 'c'.repeat(128),
		salt: Buffer.alloc(32, byte).toString('base64url'),
		nonce: Buffer.alloc(12).toString('base64url'),
		blob: Buffer.alloc(1000, byte).toString('base64url')
	});
	const opaque = (byte) => ({
		when: "provider.id == 'openai'",
		textExtraction: { text: 'always' },
		redaction: { encrypted: envelope(byte) }
	});
	const sources = [
		{
			scope: 'organization',
			config: {
				rules: {
					a_order: { mode: 'default', routing: { sort: [{ by: 'provider.id' }] } },
					z_opaque: opaque(1)
				}
			}
		},
		{ scope: 'role', id: '2', config: { rules: { z_opaque: opaque(2) } } },
		{ scope: 'key', config: {} }
	];
	const result = inspectPolicy({ sources });
	assert.ok(!result.error, result.error?.message);
	assert.deepEqual(
		result.effective.routing.sortFrom.map((item) => [item.policy.scope, item.rule]),
		[['organization', 'a_order']]
	);
	// Each opaque rule keeps its own envelope although the ordering rule before it is left out.
	assert.deepEqual(
		result.effective.rules.map((rule) => [
			rule.policy.scope,
			rule.name,
			rule.config.redaction.encrypted
		]),
		[
			['organization', 'z_opaque', envelope(1)],
			['role', 'z_opaque', envelope(2)]
		]
	);
});

test('an encrypted rule for other resources is left out, and the rules around it stay whole', () => {
	const ids = [1, 2].map((number) => `018f6f3d-0000-7000-8000-00000000000${number}`);
	const redaction = (byte) => ({
		encrypted: {
			version: 1,
			keyId: 'c'.repeat(128),
			salt: Buffer.alloc(32, byte).toString('base64url'),
			nonce: Buffer.alloc(12).toString('base64url'),
			blob: Buffer.alloc(1000, byte).toString('base64url')
		}
	});
	const rules = {
		a_here: { include: [`folder:${ids[0]}`], redaction: redaction(1) },
		b_elsewhere: { include: [`folder:${ids[1]}`], redaction: redaction(2) },
		c_excluded: { exclude: [`folder:${ids[0]}`], redaction: redaction(3) },
		d_everywhere: { redaction: redaction(4) }
	};
	const chain = (folder) => [
		{ scope: 'organization', id: 'org', config: { rules } },
		{ scope: 'folder', id: folder, config: {} },
		{ scope: 'key', id: 'key', config: {} }
	];
	const shown = (folder) =>
		inspectPolicy({ sources: chain(folder) }).effective.rules.map((rule) => [
			rule.name,
			rule.skipped,
			rule.config.redaction
		]);
	assert.deepEqual(shown(ids[0]), [
		['a_here', undefined, redaction(1)],
		['c_excluded', `folder:${ids[0]}`, redaction(3)],
		['d_everywhere', undefined, redaction(4)]
	]);
	assert.deepEqual(shown(ids[1]), [
		['b_elsewhere', undefined, redaction(2)],
		['c_excluded', undefined, redaction(3)],
		['d_everywhere', undefined, redaction(4)]
	]);
});

test('a compiler that traps is replaced on the next call without compiling the module again', () => {
	const source = { input: { asciiOnly: true } };
	const expected = inspectPolicy({ source });
	// An input past the limit fails before the compiler reads it, and the next call starts afresh.
	assert.throws(() => inspectPolicy({ source: { padding: 'x'.repeat(1 << 20) } }), /input limit/);
	const { Instance, Module } = WebAssembly;
	let instances = 0;
	let modules = 0;
	// The first new instance traps as a Go panic does, and every later call into it fails too.
	WebAssembly.Instance = function (module, imports) {
		const instance = new Instance(module, imports);
		if (++instances > 1) return instance;
		let trapped = false;
		const trap =
			(name) =>
			(...args) => {
				if (trapped || name === 'inspect') {
					trapped = true;
					throw new WebAssembly.RuntimeError('unreachable');
				}
				return instance.exports[name](...args);
			};
		const exports = { ...instance.exports };
		for (const name of ['allocate', 'inspect', 'release']) exports[name] = trap(name);
		return { exports };
	};
	WebAssembly.Module = function (...args) {
		modules += 1;
		return new Module(...args);
	};
	try {
		assert.throws(() => inspectPolicy({ source }), WebAssembly.RuntimeError);
		assert.deepEqual(inspectPolicy({ source }), expected);
		assert.equal(instances, 2);
		assert.equal(modules, 0);
	} finally {
		WebAssembly.Instance = Instance;
		WebAssembly.Module = Module;
	}
});
