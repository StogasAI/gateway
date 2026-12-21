# Gateway IGVM Build Audit

`scripts/build-release.sh <vX.Y.Z> <empty-out-dir>` builds the SEV-SNP gateway image from the tagged source. It runs on x86_64 Linux with Bash, Git, Node.js, GNU coreutils, and a running Guix daemon. `scripts/install-guix-bootstrap.sh` installs the pinned Guix release as root or with sudo, and keeps the store of a host that already runs it. Guix supplies every compiler and tool, so the host toolchain never reaches the image.

## Inputs

Everything that can change the image is in the tagged commit. Besides the files, the build uses the tag, which the gateway reports as its version, and the commit time, which init uses as the earliest valid clock time:

| Input                                                          | Purpose                                                                                                                                                                                |
| -------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `guix/channels.scm`                                            | The Guix commit that supplies every compiler and tool. Git fetches the repository and Guix authenticates the commit before use.                                                        |
| `pins.lock.json`                                               | The Guix bootstrap binary, and each upstream source (Go, Linux, edk2, systemd, virt-firmware-rs, COCONUT-SVSM, ntpd-rs, and the verifier) as a full commit with its Guix content hash. |
| `core/go.sum`, `transports/go.sum`                             | The hash of every Go module.                                                                                                                                                           |
| `locks/*.Cargo.lock`                                           | The version and hash of every Rust crate. See `locks/README.md`.                                                                                                                       |
| `patches/`                                                     | Four upstream patches, described below.                                                                                                                                                |
| `guix/linux.config`                                            | The kernel options, applied on top of `allnoconfig`.                                                                                                                                   |
| `guix/cmdline.txt`, `guix/os-release`, `guix/ntp.toml`         | The kernel command line, the image metadata, and the NTS time sources.                                                                                                                 |
| `snp-launch-policies.json`                                     | The SEV-SNP launch policies that the release manifest embeds.                                                                                                                          |
| `guix/release.scm`, `guix/modules/stogas/release/packages.scm` | The build recipe.                                                                                                                                                                      |

## Build

`build-release.sh`:

1. Copies the tracked files and any new files that Git does not ignore to a temporary directory, and builds only from that copy. It refuses uncommitted changes unless `STOGAS_RELEASE_ALLOW_DIRTY=1` is set for a local test build.
2. Runs `scripts/verify-pins.mjs`, which checks the pins that Guix cannot check: a full Guix commit, the Go toolchain line in `transports/go.mod`, the commit of the Go verifier bindings, and full-commit GitHub Action pins.
3. Downloads and vendors the Go modules with the pinned Go in a pure Guix environment. `go mod verify` checks every module against `go.sum`, and the build stops if vendoring changes `go.mod` or `go.sum`.
4. Computes the source digests of the copy, the verifier source, and the vendored Go modules.
5. Runs `guix build -f guix/release.scm`. When `STOGAS_RELEASE_GUIX_ROOT` names a path, the build also links the result there as a Guix garbage collector root in place of an earlier link, which changes no output.
6. Writes `sbom.cdx.json` with `scripts/sbom.mjs` and `THIRD-PARTY-NOTICES` with `scripts/notices.mjs` from the result's `bom.json`, which is not a release file.

A source digest identifies a directory with SHA-256 instead of Git's SHA-1. It is the SHA-256 of the canonical JSON array with one `{"mode","path","sha256"}` object per file, sorted by path: `mode` is `493` for an executable file and `420` otherwise, `path` is relative with `/` separators, and `sha256` is the file's SHA-256 in lowercase hex. `scripts/source-digest.mjs` computes it, and Stogas verifier and catalog releases use the same format.

Guix builds each package without network access, and every download must match its pinned hash. Guix substitute servers do not carry the custom packages (Go, Linux, AmdSev OVMF, the systemd EFI stub and `ukify`, the IGVM tools, ntpd-rs, the verifier, and the PDF reader), so Guix builds them from source. Unmodified Guix packages such as GCC and Rust can come from the Guix substitute servers, which build them through the Guix full-source bootstrap. The pinned Guix commit is one that `ci.guix.gnu.org` built, so the build downloads Guix's own compiled modules too. To build all of them locally instead, run the Guix daemon with `--no-substitutes`.

Guix runs two build farms, `ci.guix.gnu.org` and `bordeaux.guix.gnu.org`, and each builds every package from source on its own. The build takes prebuilt packages from `bordeaux.guix.gnu.org` first and from `ci.guix.gnu.org` when bordeaux lacks one, or in the order that `STOGAS_GUIX_SUBSTITUTE_URLS` names. GitHub's release build names `ci.guix.gnu.org` first. A package that both farms publish but built differently therefore enters GitHub's build and a default rebuild as different bytes, so matching release bytes show that neither farm's copy of it changed the image. A package that only one farm publishes, such as a new Rust release, enters both builds from that farm, because compiling it can take longer than GitLab's 3-hour job limit. Guix checks each downloaded package against the farm's signing key.

`guix/release.scm`:

1. Builds the gateway with CGO, statically linked to the verifier library, and the init program in pure Go.
2. Packs init, the gateway, `ntp-daemon`, `pdftext`, and `guix/ntp.toml` into a reproducible zstd cpio initramfs. `pdftext` is the program in `stogas/pdftext` that the gateway starts to read the text of one PDF. The guest trusts the TLS roots in the `golang.org/x/crypto/x509roots/fallback` module that `transports/go.sum` pins: the gateway compiles them in, and init writes them for `ntp-daemon` at boot.
3. Combines the kernel, the initramfs, `cmdline.txt`, and `os-release` into a unified kernel image (UKI) with the systemd EFI stub.
4. Wraps AmdSev OVMF into an SNP IGVM file with four vCPUs and adds the UKI as measured pages. The build fails if any page is unmeasured or shared, because the host could change it without changing the launch measurement.
5. Computes the launch measurement with `igvmmeasure --check-kvm` and writes `release-manifest.json`.
6. Writes `gpl-source.tar`, the source archives that Guix built the kernel, the C library, and the EFI stub from, which the GNU GPL and LGPL require beside the image.
7. Writes `bom.json`, the record of what the image contains: the crates that each Rust build linked, from `cargo tree` of that build, the edk2 sources that the firmware compiled, the versions of the compilers and C libraries, the hash and Go build information of each program, and the license files of each component.

The build sets `SOURCE_DATE_EPOCH=1`, `LC_ALL=C`, `TZ=UTC`, and umask `022`, and sets every initramfs timestamp to 1. Go binaries build with `-trimpath` and no build ID.

## Patches

Guix applies each patch with zero fuzz.

| Patch                              | Upstream         | Change                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| ---------------------------------- | ---------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `edk2-amdsev-kernel-only.patch`    | edk2             | The AmdSev firmware installs fixed ACPI tables for four vCPUs and 16 GiB of memory instead of the tables that QEMU supplies, so the guest runs no ACPI code from the host. It boots only the kernel in the IGVM file and halts if it does not start. It has no GRUB and no drivers for disks, USB, displays, keyboards, virtio devices, or host SMBIOS tables. It never reads PCI option ROMs, the host's boot order, or variables from disk, ignores the host's S3 resume flag, and always makes the stack non-executable. GenFw writes a zero PE timestamp, so the firmware builds reproducibly. |
| `virt-firmware-rs-qemu-kvm.patch`  | virt-firmware-rs | `igvm-wrap --cpus` adds an SNP VMSA for each additional vCPU at the OVMF SEV reset vector, sets the CR0 value that QEMU/KVM requires, and places the VMSAs last in vCPU order, as QEMU/KVM measures them. Includes tests.                                                                                                                                                                                                                                                                                                                                                                          |
| `svsm-igvmmeasure-qemu-kvm.patch`  | COCONUT-SVSM     | Makes `igvmmeasure` a standalone crate, accepts one VMSA per vCPU in order, and applies the CR4 and RFLAGS bits that KVM sets before it measures a VMSA. Includes tests.                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `ntpd-rs-dependency-updates.patch` | ntpd-rs          | Updates crates in the release's `Cargo.lock` until an ntpd-rs release includes them: rustls 0.23.46, with the aws-lc-rs and rustls-webpki versions it requires, for RUSTSEC-2026-0285, -0346, -0348, and -0349; crossbeam-epoch 0.9.21 for RUSTSEC-2026-0204; url 2.5.9, with the form_urlencoded version it requires, for RUSTSEC-2026-0592; chacha20 0.10.2 and pin-project-lite 0.2.19, which replace yanked versions; and serde_json 1.0.157 for RUSTSEC-2026-0649, -0650 and -0659.                                                                                                           |

## Checks During the Build

- The patched IGVM tools, the ntpd-rs protocol and daemon libraries, and the verifier run their tests. The PDF reader's tests run the built program, which reads a file only after the kernel accepts its system call filter. The Go compiler builds without the Go project's own test suite, which tests the compiler and the standard library and which the Go project runs for every version that it releases; the gateway's tests run on every commit with the Go project's own build of the same version.
- The kernel build fails if the final configuration differs from any line in `guix/linux.config`.
- `igvmmeasure --check-kvm` fails if the IGVM file breaks the rules that QEMU/KVM measurement depends on.
- The release fails if `snp-launch-policies.json` is not canonical JSON, because verifiers check the embedded policies against the hash of that file.
- The release fails if a component has no license text, or if the image holds a component under the GPL or LGPL whose source `gpl-source.tar` lacks.

## Outputs

| File                                                                                                  | Use                                                                                                           |
| ----------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------- |
| `gateway.igvm`, `release-manifest.json`, `LICENSE`, `NOTICE`, `THIRD-PARTY-NOTICES`, `gpl-source.tar` | Published in the GitHub release with a build attestation.                                                     |
| `sbom.cdx.json`                                                                                       | Published with them as the bill of materials, named in the same attestation and attested again for the image. |
| `gateway.init`, `gateway.kernel`, `gateway.initramfs.cpio.zst`                                        | Local tests.                                                                                                  |
| `kernel-config.txt`                                                                                   | Review of the full kernel configuration.                                                                      |

The manifest records the image hash and size, the launch measurement and launch policies, the source commit and digest, the digests of the verifier source and the vendored Go modules, the Guix commit, the hashes of the kernel, firmware, EFI stub, UKI, and measurement tool, and the hashes of the inputs above.

## Bill of materials

`sbom.cdx.json` is a CycloneDX 1.6 file that you can give to a vulnerability scanner such as OSV-Scanner, Grype, or Dependency-Track. `scripts/sbom.mjs` writes it from the build's `bom.json` and the tagged source, so a rebuild gives the same bytes. Its serial number is the version 5 UUID of `pkg:github/stogasai/gateway@<tag>` in the URL namespace, so each release has its own. It lists what the image contains, and no build tool:

- The firmware, the kernel, and the EFI stub, each with the hash of the built file. The firmware lists the libraries that it compiles from edk2's submodules and copies, and `sbom.mjs` fails on a compiled submodule that it does not know.
- Each program, with the hash of its file: the Go programs with the Go modules and the standard library that their build information names, and the Rust programs and the verifier library with the crates that Cargo linked.
- The C library and the compiler runtime that each program links, and the Rust standard library, at the versions that Guix built with.
- The gateway's copy of Bifrost core, with the upstream commit that it last merged as its ancestor.

A crate has the checksum of its archive, and a Go module its `go.sum` hash. A crate's license, authors and repository come from its `Cargo.toml`. The producer of a crate without authors, and of each Go module, is the account that holds its source on a code host such as GitHub, or else the domain of its repository or module path. Go modules declare no license, so `go-licenses.json` names each module's, and a test keeps it equal to the modules that `transports/go.mod` requires. The file lists the dependencies of the firmware, the programs, and the crates completely. Go records no dependencies between modules, and nothing records the code that the kernel, the EFI stub, the firmware's libraries, and the toolchain libraries took from other projects, so their dependencies are `unknown`.

GitHub attests the file for the image. To check it:

```console
gh attestation verify gateway.igvm --repo StogasAI/gateway --predicate-type https://cyclonedx.org/bom --source-ref refs/tags/<tag> --deny-self-hosted-runners
```

## License notices

`THIRD-PARTY-NOTICES` holds the license and notice texts of each component that the bill of materials lists, except the gateway and the Stogas libraries, which `LICENSE` and `NOTICE` cover. `scripts/notices.mjs` writes each text once, after the components that ship it, from the license files that `bom.json` records:

- The files at the top of each crate's package and of each vendored Go module.
- The files that Guix installs with GCC, the C library, Go, and Rust.
- The license files of the kernel, and those that the EFI stub's and the firmware's compiled files name.

A crate whose package leaves out its license file takes it from the crate's repository at the commit that the package names, which `guix/release.scm` pins by hash. A crate that offers the Apache License and ships no copy takes the Apache License's text, which names no copyright holder.

## Reproducibility

GitHub and GitLab.com's hosted runners each build every tag and attest every release file, GitLab in `gitlab-attestation.jsonl`. Stogas approves a release only if both proofs name the same files.

To check a release:

1. Check out the tag on x86_64 Linux.
2. Review `patches/` and the pins.
3. Run `stogas/release/scripts/build-release.sh <tag> <empty-dir>`.
4. Compare the new `release-manifest.json` with the published one byte for byte.
5. Check that the published `gateway.igvm` matches the hash and size in the manifest.
