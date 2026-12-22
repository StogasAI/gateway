#!/usr/bin/env bash
# shellcheck source-path=SCRIPTDIR
set -euo pipefail
umask 022

tag="${1:?usage: build-release.sh <vX.Y.Z> <empty-out-dir>}"
out_dir="${2:?usage: build-release.sh <vX.Y.Z> <empty-out-dir>}"

if [ "$(uname -s)-$(uname -m)" != "Linux-x86_64" ]; then
  echo "release builds require an x86_64 Linux host" >&2
  exit 69
fi
if [ -n "$(ls -A -- "$out_dir" 2>/dev/null)" ]; then
  echo "release output directory must be empty: $out_dir" >&2
  exit 64
fi

repo_root="$(git rev-parse --show-toplevel)"
scripts="$repo_root/stogas/release/scripts"
# shellcheck source=release-tag.sh
source "$scripts/release-tag.sh"
STOGAS_RELEASE_TAG="$tag"
STOGAS_RELEASE_SEQUENCE="$(stogas_release_sequence "$tag")"
STOGAS_RELEASE_COMMIT="$(git -C "$repo_root" rev-parse HEAD)"
STOGAS_RELEASE_TIME="$(git -C "$repo_root" show -s --format=%ct HEAD)"
export STOGAS_RELEASE_TAG STOGAS_RELEASE_SEQUENCE STOGAS_RELEASE_COMMIT STOGAS_RELEASE_TIME

# Build from one capture of the tracked and non-ignored files, never from the
# changing checkout or its ignored files.
snapshot="$(mktemp -d)"
trap 'rm -rf -- "$snapshot"' EXIT
node "$scripts/snapshot-source.mjs" "$repo_root" "$snapshot/gateway"
if [ "$(git -C "$repo_root" rev-parse HEAD)" != "$STOGAS_RELEASE_COMMIT" ]; then
  echo "gateway commit changed while the source was captured" >&2
  exit 65
fi
release_root="$snapshot/gateway/stogas/release"
node "$release_root/scripts/verify-pins.mjs"
digest() { node "$release_root/scripts/source-digest.mjs" "$1"; }
STOGAS_RELEASE_SOURCE_SHA512="$(digest "$snapshot/gateway")"

unset STOGAS_VERIFIER_SOURCE
if [ -n "${STOGAS_VERIFIER_SOURCE_ROOT:-}" ]; then
  node "$scripts/snapshot-source.mjs" "$STOGAS_VERIFIER_SOURCE_ROOT" "$snapshot/verifier"
  export STOGAS_VERIFIER_SOURCE="$snapshot/verifier"
fi

# shellcheck source=guix.sh
source "$release_root/scripts/guix.sh"
resolve_stogas_guix "$release_root"
verifier_source="${STOGAS_VERIFIER_SOURCE:-}"
if [ -z "$verifier_source" ]; then
  verifier_source="$(
    stogas_guix build --source -L "$release_root/guix/modules" \
      -e '(@ (stogas release packages) stogas-verifier)'
  )"
fi
STOGAS_RELEASE_VERIFIER_SHA512="$(digest "$verifier_source")"
"$release_root/scripts/hydrate-go-vendor.sh" "$snapshot/gateway" "${STOGAS_VERIFIER_SOURCE:-}"
STOGAS_RELEASE_VENDOR_SHA512="$(digest "$snapshot/gateway/transports/vendor")"
export STOGAS_RELEASE_SOURCE_SHA512 STOGAS_RELEASE_VERIFIER_SHA512 STOGAS_RELEASE_VENDOR_SHA512

derivation="$(
  stogas_guix build --derivations -L "$release_root/guix/modules" -f "$release_root/guix/release.scm"
)"
result="$(stogas_guix build "$derivation")"
# STOGAS_RELEASE_GUIX_ROOT names a link that registers the result as a Guix garbage collector root,
# so that `guix gc` keeps the build, and its build inputs when the daemon keeps outputs. Each build
# replaces the link when it finishes, one build at a time, since `guix build --root` fails when the
# link exists.
if [ -n "${STOGAS_RELEASE_GUIX_ROOT:-}" ]; then
  (
    flock 9
    rm -f -- "$STOGAS_RELEASE_GUIX_ROOT"
    stogas_guix build --root="$STOGAS_RELEASE_GUIX_ROOT" "$derivation" > /dev/null
  ) 9> "$STOGAS_RELEASE_GUIX_ROOT.lock"
fi
mkdir -p "$out_dir"
cp -r -- "$result"/. "$out_dir"/
chmod -R u+w -- "$out_dir"
# bom.json is what the build tells sbom.mjs and notices.mjs, not a release file.
rm -- "$out_dir/bom.json"
node "$release_root/scripts/sbom.mjs" "$snapshot/gateway" "$result" > "$out_dir/sbom.cdx.json"
node "$release_root/scripts/notices.mjs" "$snapshot/gateway" "$result" > "$out_dir/THIRD-PARTY-NOTICES"
node "$release_root/scripts/manifest.mjs" "$out_dir"
