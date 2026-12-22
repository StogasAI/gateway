#!/usr/bin/env bash
# .gitlab-ci.yml runs this script with only the variables that it names, to rebuild a release tag
# as GitHub's build does, with Guix packages from the other Guix build farm first, and to sign a
# build proof for every release file.
set -euo pipefail
test "$(git rev-parse HEAD)" = "$CI_COMMIT_SHA"
test -z "$(git status --porcelain)"

stogas/release/scripts/install-guix-bootstrap.sh
stogas/release/scripts/build-release.sh "$CI_COMMIT_TAG" /builds/release
node stogas/release/scripts/provenance.mjs /builds/release > /builds/statement.json

curl --fail --location --silent --show-error --retry 5 --retry-all-errors --output /usr/local/bin/cosign \
  https://github.com/sigstore/cosign/releases/download/v3.1.7/cosign-linux-amd64
echo '51c91de4d1a42872db0067b48518175e8cb08f6c1d53c21bdc8cb1c552f53afe  /usr/local/bin/cosign' |
  sha256sum --check --strict -
chmod 755 /usr/local/bin/cosign
# Cosign signs with a Fulcio certificate for the job's ID token and logs the proof in the Rekor v2
# log that Sigstore's TUF repository names, with a timestamp that dates the entry. Verifiers accept
# GitLab's proof only from Rekor v2, whose every entry can be read, so no proof made in the
# project's name can go unseen.
cosign signing-config create --with-default-rekor-v2 --out /builds/signing-config.json
cosign attest-blob --signing-config /builds/signing-config.json --statement /builds/statement.json \
  --bundle gitlab-attestation.jsonl --yes
