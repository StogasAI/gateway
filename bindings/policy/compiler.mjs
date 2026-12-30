import { WASI, File, OpenFile, ConsoleStdout } from '@bjorn3/browser_wasi_shim';

const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });

// The sections whose values a customer key can encrypt, in the order inspection reports them.
const encryptableSections = ['export', 'instructions', 'redaction', 'screening'];
// Whether a value holds an encrypted value, as the compiler finds them: an object whose only
// member is `encrypted`, an object, at most eight levels inside the section.
const sealed = (value, depth = 0) => {
	if (!value || typeof value !== 'object') return false;
	if (Array.isArray(value)) return depth < 8 && value.some((item) => sealed(item, depth + 1));
	const names = Object.keys(value);
	if (names.length === 1 && names[0] === 'encrypted') {
		const envelope = value.encrypted;
		if (envelope && typeof envelope === 'object' && !Array.isArray(envelope)) return true;
	}
	return depth < 8 && names.some((name) => sealed(value[name], depth + 1));
};
// The sections of a policy or a rule that hold encrypted values, each as it was saved. Inspection
// leaves them to the host.
const encryptedSections = (settings) =>
	encryptableSections.flatMap((name) =>
		sealed(settings[name]) ? [{ name, config: settings[name] }] : []
	);

// Initialization is explicit so hosts can create the compiler inside their
// request context. The WASI instance has no files, environment or network.
export function createPolicyCompiler(module) {
	const discard = () => {};
	const wasi = new WASI(
		[],
		[],
		[
			new OpenFile(new File(new Uint8Array())),
			new ConsoleStdout(discard),
			new ConsoleStdout(discard)
		],
		{ debug: false }
	);
	const instance = new WebAssembly.Instance(module, { wasi_snapshot_preview1: wasi.wasiImport });
	wasi.initialize(instance);
	const { allocate, inspect, release, memory } = instance.exports;
	function call(request) {
		const bytes = encoder.encode(JSON.stringify(request));
		const pointer = allocate(bytes.length);
		if (!pointer) throw new Error('Policy inspection exceeds its input limit');
		new Uint8Array(memory.buffer, pointer, bytes.length).set(bytes);
		const result = inspect();
		const offset = Number(result >> 32n);
		const length = Number(result & 0xffffffffn);
		return JSON.parse(decoder.decode(new Uint8Array(memory.buffer, offset, length)));
	}
	return {
		inspect(request) {
			try {
				if (!request || typeof request !== 'object') return call({ operation: 'invalid' });
				if (Object.hasOwn(request, 'operation') || Object.hasOwn(request, 'item'))
					return call({ operation: 'invalid' });
				// A stored source, compiled as a gateway compiles it for a request.
				if (Object.hasOwn(request, 'stored')) {
					const { stored, ...header } = request;
					return call({ ...header, operation: 'stored', source: stored });
				}
				if (!Array.isArray(request.sources)) return call({ ...request, operation: 'source' });
				const { sources, ...header } = request;
				const begin = call({ ...header, operation: 'begin' });
				if (begin?.error) return begin;
				for (const item of sources) {
					const next = call({ operation: 'append', item });
					if (next?.error) return next;
				}
				const result = call({ operation: 'finish' });
				const rules = result.effective?.rules;
				if (rules) {
					const originals = sources.flatMap((source) =>
						Object.keys(source.config.rules ?? {})
							.sort()
							.map((name) => ({ source, name, config: source.config.rules[name] }))
					);
					let next = 0;
					for (const original of originals) {
						const rule = rules[next];
						// Inspection leaves out a rule that covers none of the chain's resources, and one
						// whose only setting is the default ordering, which routing.sort shows.
						if (
							rule?.name !== original.name ||
							rule.policy?.scope !== original.source.scope ||
							(rule.policy?.id ?? '') !== (original.source.id ?? '')
						)
							continue;
						next += 1;
						for (const { name, config } of encryptedSections(original.config)) {
							const section = rule.config?.[name];
							if (!section || !Object.hasOwn(section, 'encrypted'))
								throw new Error('Policy inspection returned invalid rule references');
							rule.config[name] = structuredClone(config);
						}
					}
					if (next !== rules.length)
						throw new Error('Policy inspection returned invalid rule references');
				}
				const opaque = result.effective?.uncheckedSections;
				if (opaque) {
					const envelopes = sources.flatMap((source) => encryptedSections(source.config));
					if (opaque.length !== envelopes.length)
						throw new Error('Policy inspection returned invalid opaque references');
					for (const [index, item] of opaque.entries()) {
						if (item.section !== envelopes[index].name || item.config !== null)
							throw new Error('Policy inspection returned invalid opaque references');
						item.config = structuredClone(envelopes[index].config);
					}
				}
				return result;
			} finally {
				release();
			}
		}
	};
}
