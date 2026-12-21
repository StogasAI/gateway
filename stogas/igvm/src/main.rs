//! Builds the gateway's SEV-SNP image: an IGVM file whose measured pages hold Linux, its
//! initramfs and command line, and the tables that firmware would otherwise write, so that the
//! guest starts Linux directly and runs no firmware.
//!
//! Usage: `stogas-igvm KERNEL INITRAMFS CMDLINE DSDT OUTPUT`. It writes the image to OUTPUT and
//! prints its launch measurement in hex.

mod acpi;
mod boot;
mod efi;
mod image;
mod kernel;
mod layout;
mod measure;
mod vmsa;

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [kernel, initramfs, cmdline, dsdt, output] = &args[..] else {
        eprintln!("usage: stogas-igvm KERNEL INITRAMFS CMDLINE DSDT OUTPUT");
        return ExitCode::from(2);
    };
    match run(kernel, initramfs, cmdline, dsdt, output) {
        Ok(measurement) => {
            println!("{measurement}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("stogas-igvm: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run(
    kernel: &str,
    initramfs: &str,
    cmdline: &str,
    dsdt: &str,
    output: &str,
) -> Result<String, String> {
    let read = |path: &str| std::fs::read(path).map_err(|error| format!("{path}: {error}"));
    let cmdline_file = String::from_utf8(read(cmdline)?)
        .map_err(|_| format!("{cmdline}: the command line is not UTF-8"))?;
    let image = image::build(&image::Inputs {
        kernel: &read(kernel)?,
        initramfs: &read(initramfs)?,
        cmdline: cmdline_file.strip_suffix('\n').unwrap_or(&cmdline_file),
        dsdt: &read(dsdt)?,
    })?;
    std::fs::write(output, &image.file).map_err(|error| format!("{output}: {error}"))?;
    Ok(image
        .measurement
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}
