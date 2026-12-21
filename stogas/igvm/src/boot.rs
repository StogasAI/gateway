//! The zero page (`struct boot_params`) that Linux starts with, and its command line, as a boot
//! loader writes them under Linux's x86 boot protocol.

use crate::efi::{DESCRIPTOR_SIZE, DESCRIPTOR_VERSION, MEMORY_MAP_ADDRESS};
use crate::kernel::Kernel;
use crate::layout::{ACPI, CMDLINE, EFI, PAGE, Plan};

const ACPI_RSDP_ADDR: usize = 0x070;
const EFI_INFO: usize = 0x1c0;
const E820_ENTRIES: usize = 0x1e8;
const SETUP_HEADER: usize = 0x1f1;
const TYPE_OF_LOADER: usize = 0x210;
const RAMDISK_IMAGE: usize = 0x218;
const RAMDISK_SIZE: usize = 0x21c;
const CMD_LINE_PTR: usize = 0x228;
const E820_TABLE: usize = 0x2d0;
const E820_ENTRY_SIZE: usize = 20;
const E820_MAX_ENTRIES: usize = 128;

/// A boot loader that has no number of its own.
const UNDEFINED_LOADER: u8 = 0xff;
/// "EL64": the EFI system table and memory map are 64-bit.
const EFI64_LOADER_SIGNATURE: &[u8; 4] = b"EL64";

pub fn zero_page(
    kernel: &Kernel,
    plan: &Plan,
    efi_memory_map_size: u32,
) -> Result<Vec<u8>, String> {
    let mut page = vec![0u8; PAGE as usize];
    let mut put = |at: usize, bytes: &[u8]| page[at..at + bytes.len()].copy_from_slice(bytes);
    put(SETUP_HEADER, kernel.setup_header);
    put(TYPE_OF_LOADER, &[UNDEFINED_LOADER]);
    let initramfs_size = plan.initramfs.end - plan.initramfs.start;
    put(
        RAMDISK_IMAGE,
        &u32::try_from(plan.initramfs.start).unwrap().to_le_bytes(),
    );
    put(
        RAMDISK_SIZE,
        &u32::try_from(initramfs_size)
            .map_err(|_| "the initramfs is larger than 4 GiB")?
            .to_le_bytes(),
    );
    put(CMD_LINE_PTR, &u32::try_from(CMDLINE).unwrap().to_le_bytes());
    put(ACPI_RSDP_ADDR, &ACPI.to_le_bytes());

    put(EFI_INFO, EFI64_LOADER_SIGNATURE);
    put(EFI_INFO + 4, &u32::try_from(EFI).unwrap().to_le_bytes());
    put(EFI_INFO + 8, &(DESCRIPTOR_SIZE as u32).to_le_bytes());
    put(EFI_INFO + 12, &DESCRIPTOR_VERSION.to_le_bytes());
    put(
        EFI_INFO + 16,
        &u32::try_from(MEMORY_MAP_ADDRESS).unwrap().to_le_bytes(),
    );
    put(EFI_INFO + 20, &efi_memory_map_size.to_le_bytes());

    let e820 = plan.e820();
    if e820.len() > E820_MAX_ENTRIES {
        return Err("the E820 map has more entries than the zero page holds".into());
    }
    put(E820_ENTRIES, &[e820.len() as u8]);
    for (index, (start, length, kind)) in e820.iter().enumerate() {
        let entry = E820_TABLE + index * E820_ENTRY_SIZE;
        put(entry, &start.to_le_bytes());
        put(entry + 8, &length.to_le_bytes());
        put(entry + 16, &(*kind as u32).to_le_bytes());
    }
    Ok(page)
}

/// The command line page: the line and its terminating zero.
pub fn cmdline(kernel: &Kernel, line: &str) -> Result<Vec<u8>, String> {
    if line.contains('\0') {
        return Err("the command line contains a zero byte".into());
    }
    let longest = kernel.cmdline_size.min(PAGE - 1);
    if line.len() as u64 > longest {
        return Err(format!("the command line is longer than {longest} bytes"));
    }
    let mut page = line.as_bytes().to_vec();
    page.resize(PAGE as usize, 0);
    Ok(page)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kernel::{parse, tests::bzimage};
    use crate::layout::{E820, plan};

    fn u32_at(page: &[u8], at: usize) -> u32 {
        u32::from_le_bytes(page[at..at + 4].try_into().unwrap())
    }
    fn u64_at(page: &[u8], at: usize) -> u64 {
        u64::from_le_bytes(page[at..at + 8].try_into().unwrap())
    }

    #[test]
    fn writes_the_fields_that_linux_reads() {
        let image = bzimage(0x34_2200);
        let kernel = parse(&image).unwrap();
        let plan = plan(&kernel, 0x1e5_4321).unwrap();
        let page = zero_page(&kernel, &plan, 11 * 40).unwrap();

        // The kernel's setup header, with the fields that the loader fills.
        let header_end = 0x202 + image[0x201] as usize;
        let loader = [
            TYPE_OF_LOADER..TYPE_OF_LOADER + 1,
            RAMDISK_IMAGE..0x220,
            CMD_LINE_PTR..0x22c,
        ];
        for at in SETUP_HEADER..header_end {
            if !loader.iter().any(|range| range.contains(&at)) {
                assert_eq!(page[at], image[at], "{at:#x}");
            }
        }
        assert_eq!(page[TYPE_OF_LOADER], 0xff);
        assert_eq!(u32_at(&page, RAMDISK_IMAGE), 0x2a0_0000);
        assert_eq!(u32_at(&page, RAMDISK_SIZE), 0x1e5_4321);
        assert_eq!(u32_at(&page, CMD_LINE_PTR), 0x8000);
        assert_eq!(u64_at(&page, ACPI_RSDP_ADDR), 0x9f000);
        assert_eq!(&page[EFI_INFO..EFI_INFO + 4], b"EL64");
        assert_eq!(
            [4, 8, 12, 16, 20].map(|offset| u32_at(&page, EFI_INFO + offset)),
            [0x9d000, 40, 1, 0x9d800, 440]
        );
        let entries = page[E820_ENTRIES] as usize;
        let e820: Vec<(u64, u64, u32)> = (0..entries)
            .map(|index| {
                let entry = E820_TABLE + index * E820_ENTRY_SIZE;
                (
                    u64_at(&page, entry),
                    u64_at(&page, entry + 8),
                    u32_at(&page, entry + 16),
                )
            })
            .collect();
        let expected: Vec<(u64, u64, u32)> = plan
            .e820()
            .into_iter()
            .map(|(start, length, kind)| (start, length, kind as u32))
            .collect();
        assert_eq!(e820, expected);
        assert_eq!(e820[0].2, E820::Ram as u32);
        // Everything else stays zero: no screen, no boot drive and no setup_data.
        let filled = [
            ACPI_RSDP_ADDR..ACPI_RSDP_ADDR + 8,
            EFI_INFO..EFI_INFO + 24,
            E820_ENTRIES..E820_ENTRIES + 1,
            SETUP_HEADER..header_end,
            E820_TABLE..E820_TABLE + entries * E820_ENTRY_SIZE,
        ];
        for (at, byte) in page.iter().enumerate() {
            if !filled.iter().any(|range| range.contains(&at)) {
                assert_eq!(*byte, 0, "{at:#x}");
            }
        }
    }

    #[test]
    fn writes_the_command_line_that_the_kernel_reads() {
        let image = bzimage(0x1000);
        let kernel = parse(&image).unwrap();
        let page = cmdline(&kernel, "console=ttyS0 panic=-1").unwrap();
        assert_eq!(&page[..23], b"console=ttyS0 panic=-1\0");
        assert_eq!(page.len(), 4096);
        assert!(cmdline(&kernel, &"a".repeat(2047)).is_ok());
        assert!(
            cmdline(&kernel, &"a".repeat(2048))
                .err()
                .unwrap()
                .contains("longer than 2047")
        );
        assert!(
            cmdline(&kernel, "a\0b")
                .err()
                .unwrap()
                .contains("zero byte")
        );
    }
}
