# Gateway IGVM Build Audit

`scripts/build-release.sh <vX.Y.Z> <empty-out-dir>` builds the SEV-SNP gateway image from the tagged source. It runs on x86_64 Linux with Bash, Git, Node.js, GNU coreutils, and a running Guix daemon. `scripts/install-guix-bootstrap.sh` installs the pinned Guix release as root or with sudo, and keeps the store of a host that already runs it. Guix supplies every compiler and tool, so the host toolchain never reaches the image.

## Inputs

Everything that can change the image is in the tagged commit. Besides the files, the build uses the tag, which the gateway reports as its version, and the commit time, which init uses as the earliest valid clock time:

| Input                                                          | Purpose                                                                                                                                                                                                                                        |
| -------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `guix/channels.scm`                                            | The Guix commit that supplies every compiler and tool. Git fetches the repository and Guix authenticates the commit before use.                                                                                                                |
| `pins.lock.json`                                               | The Guix bootstrap binary, the kernel.org archive of Linux by the SHA-256 that kernel.org signs in `sha256sums.asc`, and each other upstream source (Go, COCONUT-SVSM, ntpd-rs, and the verifier) as a full commit with its Guix content hash. |
| `core/go.sum`, `transports/go.sum`                             | The hash of every Go module.                                                                                                                                                                                                                   |
| `locks/*.Cargo.lock`                                           | The version and hash of every Rust crate. See `locks/README.md`.                                                                                                                                                                               |
| `patches/`                                                     | Four patches of upstream sources, described below.                                                                                                                                                                                             |
| `guix/linux.config`                                            | The kernel options, applied on top of `allnoconfig`.                                                                                                                                                                                           |
| `guix/cmdline.txt`, `guix/dsdt.asl`, `guix/ntp.toml`           | The kernel command line, the guest's ACPI DSDT, and the NTS time sources.                                                                                                                                                                      |
| `stogas/igvm/`                                                 | The program that builds the image.                                                                                                                                                                                                             |
| `snp-launch-policies.json`                                     | The SEV-SNP launch policies that the release manifest embeds.                                                                                                                                                                                  |
| `guix/release.scm`, `guix/modules/stogas/release/packages.scm` | The build recipe.                                                                                                                                                                                                                              |

## Build

`build-release.sh`:

1. Copies the files of the checked-out commit to a temporary directory, and builds only from that copy, so uncommitted work never enters a release. With `STOGAS_RELEASE_ALLOW_DIRTY=1`, for a local test build, it copies the tracked files as they are and any new files that Git does not ignore.
2. Runs `scripts/verify-pins.mjs`, which checks the pins that Guix cannot check, or checks only at its last step: a full Guix commit, the Go toolchain line in `transports/go.mod`, the commit of the Go verifier bindings, full-commit GitHub Action pins, and the versions of the crates whose license comes from their repository.
3. Downloads and vendors the Go modules with the pinned Go in a pure Guix environment. `go mod verify` checks every module against `go.sum`, and the build stops if vendoring changes `go.mod` or `go.sum`.
4. Computes the source digest of the copy, which the manifest names.
5. Runs `guix build -f guix/release.scm`. When `STOGAS_RELEASE_GUIX_ROOT` names a path, the build also links the result there as a Guix garbage collector root in place of an earlier link, which changes no output.
6. Writes `sbom.cdx.json` with `scripts/sbom.mjs` and `licenses.txt` with `scripts/licenses.mjs` from the result's `bom.json`, which is not a release file.
7. Adds the SHA-512 and size of each file beside the image to `release-manifest.json` with `scripts/manifest.mjs`, so that the manifest names every other release file.

A source digest identifies a directory with SHA-512 instead of Git's SHA-1. It is the SHA-512 of the canonical JSON array with one `{"mode","path","sha512"}` object per file, sorted by path: `mode` is `493` for an executable file and `420` otherwise, `path` is relative with `/` separators, and `sha512` is the file's SHA-512 in lowercase hex. `scripts/source-digest.mjs` computes it, and Stogas verifier and catalog releases use the same format.

Guix builds each package without network access, and every download must match its pinned hash. Guix substitute servers do not carry the custom packages (Go, Linux, the image builder, `igvmmeasure`, ntpd-rs, the verifier, and the PDF reader), so Guix builds them from source. Unmodified Guix packages such as GCC and Rust can come from the Guix substitute servers, which build them through the Guix full-source bootstrap. The pinned Guix commit is one that `ci.guix.gnu.org` built, so the build downloads Guix's own compiled modules too. To build all of them locally instead, run the Guix daemon with `--no-substitutes`.

Guix runs two build farms, `ci.guix.gnu.org` and `bordeaux.guix.gnu.org`, and each builds every package from source on its own. The build takes prebuilt packages from `bordeaux.guix.gnu.org` first and from `ci.guix.gnu.org` when bordeaux lacks one, or in the order that `STOGAS_GUIX_SUBSTITUTE_URLS` names. GitHub's release build names `ci.guix.gnu.org` first. A package that both farms publish but built differently therefore enters GitHub's build and a default rebuild as different bytes, so matching release bytes show that neither farm's copy of it changed the image. A package that only one farm publishes, such as a new Rust release, enters both builds from that farm, because compiling it can take longer than GitLab's 3-hour job limit. Guix checks each downloaded package against the farm's signing key.

`guix/release.scm`:

1. Builds the gateway with CGO, statically linked to the verifier library, and the init program in pure Go.
2. Packs init, the gateway, `ntp-daemon`, `pdftext`, and `guix/ntp.toml` into a reproducible zstd cpio initramfs. `pdftext` is the program in `stogas/pdftext` that the gateway starts to read the text of one PDF. The guest trusts the TLS roots in the `golang.org/x/crypto/x509roots/fallback` module that `transports/go.sum` pins: the gateway compiles them in, and init writes them for `ntp-daemon` at boot.
3. Compiles `dsdt.asl` with `iasl`, which fails on a warning too.
4. Builds the IGVM file with `stogas-igvm` from the kernel, the initramfs, `cmdline.txt` and the DSDT, as [Boot without firmware](#boot-without-firmware) describes. `stogas-igvm` measures the file that it wrote, and fails if a page is unmeasured or shared, because the host could change such a page without changing the launch measurement.
5. Measures the file again with `igvmmeasure --check-kvm`, which must find the same launch measurement and list only measured pages, and writes `release-manifest.json`.
6. Writes `gpl-source.tar`, the source archives that Guix built the kernel and the C library from, which the GNU GPL and LGPL require beside the image.
7. Writes `bom.json`, the record of what the image contains: the crates that each Rust build linked, from `cargo tree` of that build, the versions of the compilers and C libraries, the hash and Go build information of each program, and the license files of each component.

The build sets `SOURCE_DATE_EPOCH=1`, `LC_ALL=C`, `TZ=UTC`, and umask `022`, and sets every initramfs timestamp to 1. Go binaries build with `-trimpath` and no build ID.

## Boot without firmware

The guest runs no firmware. Its launch measurement covers every page that it starts with, and `stogas-igvm` writes the pages that a boot loader and firmware would otherwise prepare:

- The zero page and command line of Linux's x86 boot protocol, with the E820 memory map.
- ACPI tables for QEMU's q35 machine with four vCPUs: the FADT, FACS, MADT and the DSDT from `dsdt.asl`. The MADT has no multiprocessor wakeup structure, through which the host could choose where a vCPU starts, and the FADT gives no ACPI timer, because Secure TSC gives the time.
- An EFI system table that offers no boot or runtime services. Its configuration table points to the SEV-SNP secrets and CPUID pages, and to the bitmap of the memory that Linux accepts on first use, and the zero page points to it and to the EFI memory map.
- The kernel at the address that it is built for, with the whole range that it decompresses itself in, and the initramfs with the 2 MiB of memory after it. Linux reads a few bytes past the end of a page of text, and it puts the initramfs's pages to other use without first accepting the memory after them.
- Page tables that map the first 2 GiB of memory at its own addresses as encrypted memory. Everything above is in that range.

The first vCPU starts at Linux's 64-bit entry point in long mode on those page tables, as the boot protocol requires. From there Linux runs no CPUID instruction until it has loaded the CPUID page that the processor's security processor checked. Its 32-bit entry point instead asks the host where the memory encryption bit is, and a host that answers 0 makes it map all memory as shared without a check. The page tables set the encryption bit at position 51, where every processor with SEV-SNP has it and where the host's launch command states it. On a processor with the bit elsewhere, the first memory access faults and the guest stops. The other vCPUs halt until Linux starts each one with its own state. `no5lvl` keeps 4-level paging, which is enough for 16 GiB, on every processor generation, so the boot never switches paging modes. The guest has 16 GiB of memory and four vCPUs: the measurement covers one VMSA for each vCPU, the memory maps describe 16 GiB, and the manifest states both for the host that launches the image. The host fills the CPUID page and the processor's security processor checks it, and the security processor writes the secrets page, so the measurement covers their place but not their content. One image therefore runs on each processor generation that the launch policies list.

## Patches

Guix applies each patch with zero fuzz.

| Patch                              | Upstream     | Change                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| ---------------------------------- | ------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `linux-secure-tsc-frequency.patch` | Linux        | Linux takes the frequency of the guest's Secure TSC as the processor reports it. Since its fix of CVE-2025-38508, Linux lowers it by the firmware's TSC_FACTOR, the 0.2% that spread-spectrum clocking takes from a processor's clock, because the firmware speeds up the guest's TSC by as much. That is right on a host with such clocking. On a gateway's host, which has none, it made every guest's clock run 0.2% fast, four times what a time daemon can correct.                 |
| `linux-snp-ap-init.patch`          | Linux        | Linux starts each vCPU but the first for the first time with an SEV-SNP AP creation request for INIT, then sends INIT and SIPI. KVM starts a vCPU that has never run only on INIT and SIPI, and without firmware no vCPU but the first has run before Linux starts it. A later start of the same vCPU uses the plain request, as before.                                                                                                                                                 |
| `linux-virtio-shadow-flags.patch`  | Linux        | Fixes CVE-2026-143299, which Linux 6.18 has not fixed: when the host returns a buffer, Linux reads from memory that the host can write whether the buffer has another descriptor, so the host could make it free descriptors that are in use. Linux now reads that from its own copy. This is upstream's commit e498eb93f961, with a second change that 6.18 needs, because its copy is wrong for the receive buffers of the network driver.                                             |
| `svsm-igvmmeasure-qemu-kvm.patch`  | COCONUT-SVSM | Makes `igvmmeasure` a standalone crate, accepts one VMSA per vCPU in order and a first VMSA in long mode, and applies the CR4 and RFLAGS bits that KVM sets before it measures a VMSA. Includes tests.                                                                                                                                                                                                                                                                                   |
| `ntpd-rs-dependency-updates.patch` | ntpd-rs      | Updates crates in the release's `Cargo.lock` until an ntpd-rs release includes them: rustls 0.23.46, with the aws-lc-rs and rustls-webpki versions it requires, for RUSTSEC-2026-0285, -0346, -0348, and -0349; crossbeam-epoch 0.9.21 for RUSTSEC-2026-0204; url 2.5.9, with the form_urlencoded version it requires, for RUSTSEC-2026-0592; chacha20 0.10.2 and pin-project-lite 0.2.19, which replace yanked versions; and serde_json 1.0.157 for RUSTSEC-2026-0649, -0650 and -0659. |

## Checks During the Build

- The image builder, the patched `igvmmeasure`, the ntpd-rs protocol and daemon libraries, and the verifier run their tests. The image builder's tests include a launch measurement that `igvmmeasure` computed. The PDF reader's tests run the built program, which reads a file only after the kernel accepts its system call filter. The Go compiler builds without the Go project's own test suite, which tests the compiler and the standard library and which the Go project runs for every version that it releases; the gateway's tests run on every commit with the Go project's own build of the same version.
- The kernel build fails if the final configuration differs from any line in `guix/linux.config`.
- `igvmmeasure --check-kvm` fails if the IGVM file breaks the rules that QEMU/KVM measurement depends on, and the release fails unless it finds the measurement that `stogas-igvm` printed.
- Verifiers accept exactly the launch values that `snp-launch-policies.json` sets, and CI fails if one of them lets the host debug or migrate the guest or give it CXL memory.
- The release fails if a component has no license text, or if the image holds a component under the GPL or LGPL whose source `gpl-source.tar` lacks.

## Outputs

| File                                                                                       | Use                                                                   |
| ------------------------------------------------------------------------------------------ | --------------------------------------------------------------------- |
| `gateway.igvm`, `release-manifest.json`, `sbom.cdx.json`, `licenses.txt`, `gpl-source.tar` | Published in the GitHub release with the build proofs that name them. |
| `gateway.init`, `gateway.kernel`, `gateway.initramfs.cpio.zst`                             | Local tests.                                                          |
| `kernel-config.txt`                                                                        | Review of the full kernel configuration.                              |

The manifest records the size and SHA-512 of every other release file, so whoever trusts the manifest can check each of them. Both build proofs and Stogas's signature name the manifest. The proofs also name each file by its SHA-256, which is what `gh attestation verify` looks for. The manifest also names the source commit and digest, the launch measurement, the launch policies, the guest's vCPU count and memory size, and the oldest catalog that the gateway reads. It names no input and no part of the image: the source digest covers every input above, and the bill of materials names the kernel and each program with its hash, so it shows which part of a different rebuild differs.

## Bill of materials

`sbom.cdx.json` is a CycloneDX 1.6 file that you can give to a vulnerability scanner such as OSV-Scanner, Grype, or Dependency-Track. `scripts/sbom.mjs` writes it from the build's `bom.json` and the tagged source, so a rebuild gives the same bytes. Its serial number is the version 5 UUID of `pkg:github/stogasai/gateway@<tag>` in the URL namespace, so each release has its own. It lists what the image contains, and no build tool:

- The kernel, with the hash of the built file.
- Each program, with the hash of its file: the Go programs with the Go modules and the standard library that their build information names, and the Rust programs and the verifier library with the crates that Cargo linked.
- The C library and the compiler runtime that each program links, and the Rust standard library, at the versions that Guix built with.
- The gateway's copy of Bifrost core, with the upstream commit that it last merged as its ancestor.

A crate has the checksum of its archive, and a Go module its `go.sum` hash. A crate's license, authors and repository come from its `Cargo.toml`. The producer of a crate without authors, and of each Go module, is the account that holds its source on a code host such as GitHub, or else the domain of its repository or module path. Go modules declare no license, so `go-licenses.json` names each module's, and a test keeps it equal to the modules that `transports/go.mod` requires. The file lists the dependencies of the programs and the crates completely. Go records no dependencies between modules, and nothing records the code that the kernel and the toolchain libraries took from other projects, so their dependencies are `unknown`.

Both build proofs of a release name the file, and the file names the image by its SHA-512.

## Licenses

`licenses.txt` holds the license and notice texts of each component that the bill of materials lists. `scripts/licenses.mjs` writes each text once, after the components that ship it, from the source and the license files that `bom.json` records:

- The gateway's `LICENSE` and `NOTICE`, which also cover its copy of Bifrost core.
- The files at the top of each crate's package and of each vendored Go module.
- The files that Guix installs with GCC, the C library, Go, and Rust.
- The license files of the kernel.

A crate whose package leaves out its license file takes it from the crate's repository at the commit that the package names, which `guix/release.scm` pins by hash. A crate that offers the Apache License and ships no copy takes the Apache License's text, which names no copyright holder.

## Reproducibility

GitHub and GitLab.com's hosted runners each build every tag and attest every release file, GitLab in `gitlab-attestation.jsonl`. Stogas signs a release's manifest only if both proofs name the manifest and exactly the files that it names, so the signature covers every file.

To check a release:

1. Check out the tag on x86_64 Linux.
2. Review `patches/` and the pins.
3. Run `stogas/release/scripts/build-release.sh <tag> <empty-dir>`.
4. Compare the new `release-manifest.json` with the published one byte for byte.
5. In the directory of the published files, check them against the manifest:

   ```console
   jq -r '.artifacts | to_entries[] | "\(.value.sha512)  \(.key)"' release-manifest.json | sha512sum --check --ignore-missing
   ```
