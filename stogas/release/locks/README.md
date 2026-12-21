# Rust lockfiles

Each lockfile pins every crate that a Rust release tool uses. Guix reads these copies before it fetches the upstream source, downloads each crate by its checksum, and builds with `cargo --locked --offline`. If the upstream source has its own `Cargo.lock`, the build fails unless it is identical to the copy here.

- `igvmmeasure.Cargo.lock` builds the SVSM `igvmmeasure` tool, which `svsm-igvmmeasure-qemu-kvm.patch` turns into a standalone crate.
- `ntpd-rs.Cargo.lock` builds `ntp-daemon`, which keeps the guest clock synchronized over NTS. It is the upstream lock with `ntpd-rs-dependency-updates.patch` applied.
- `stogas-verifier.Cargo.lock` builds the offline evidence verifier that the gateway links.
- `pdftext.Cargo.lock` builds `stogas-pdftext`, which reads the text of a PDF for the gateway. The crate in `stogas/pdftext` holds the same lock for builds outside a release.
- `igvm.Cargo.lock` builds `stogas-igvm`, which builds the SEV-SNP image. The crate in `stogas/igvm` holds the same lock for builds outside a release.
