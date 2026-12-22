// Writes the in-toto statement that GitLab's rebuild signs, which names the release manifest and
// every file that the manifest names.
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

const [release] = process.argv.slice(2);
const environment = process.env;
const project = environment.CI_PROJECT_URL;
const ref = `refs/tags/${environment.CI_COMMIT_TAG}`;
const read = (name) => readFileSync(join(release, name));
const { artifacts } = JSON.parse(read('release-manifest.json'));

const statement = {
	_type: 'https://in-toto.io/Statement/v1',
	subject: ['release-manifest.json', ...Object.keys(artifacts)].map((name) => ({
		name,
		digest: { sha256: createHash('sha256').update(read(name)).digest('hex') }
	})),
	predicateType: 'https://slsa.dev/provenance/v1',
	predicate: {
		buildDefinition: {
			buildType: 'https://stogas.ai/docs/reproducible-builds#rebuild-a-release',
			externalParameters: { source: project, ref, configuration: '.gitlab-ci.yml' },
			resolvedDependencies: [
				{ uri: `git+${project}@${ref}`, digest: { gitCommit: environment.CI_COMMIT_SHA } }
			]
		},
		runDetails: {
			builder: { id: `${project}/-/runners/${environment.CI_RUNNER_ID}` },
			metadata: {
				invocationId: environment.CI_PIPELINE_URL,
				startedOn: environment.CI_PIPELINE_CREATED_AT,
				finishedOn: new Date().toISOString().replace(/\.\d+Z$/, 'Z')
			}
		}
	}
};
process.stdout.write(`${JSON.stringify(statement, null, 2)}\n`);
