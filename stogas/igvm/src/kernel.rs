//! The fields of a bzImage that a loader reads, as Linux's x86 boot protocol defines them
//! (Documentation/arch/x86/boot.rst).

/// Protocol 2.14 added `acpi_rsdp_addr`, through which Linux finds the image's ACPI tables
/// instead of searching memory that the host controls.
const MIN_PROTOCOL: u16 = 0x020e;
/// The end of the setup header that protocol 2.14 defines, and the zero page's next field after
/// the setup header.
const SETUP_HEADER_MIN: usize = 0x268;
const SETUP_HEADER_LIMIT: usize = 0x290;
/// The 64-bit entry point, from the start of the protected-mode kernel.
pub const ENTRY_64: u64 = 0x200;
/// `loadflags`: the protected-mode kernel runs from 1 MiB or above.
const LOADED_HIGH: u8 = 0x01;
/// `xloadflags`: the kernel is 64-bit.
const XLF_KERNEL_64: u16 = 0x0001;

pub struct Kernel<'a> {
    /// The setup header, from offset 0x1f1 to its end, which the zero page holds at the same
    /// offsets.
    pub setup_header: &'a [u8],
    /// The protected-mode kernel, which holds the 64-bit entry point `ENTRY_64` bytes in.
    pub code: &'a [u8],
    /// The address that the kernel is built to run at, where the image loads it.
    pub load_address: u64,
    /// The memory from the load address that the kernel uses until it has decompressed itself.
    pub init_size: u64,
    /// The longest command line that the kernel reads, without its terminating zero.
    pub cmdline_size: u64,
    /// The highest address that the initramfs may use.
    pub initrd_addr_max: u64,
}

pub fn parse(image: &[u8]) -> Result<Kernel<'_>, String> {
    let bytes = |at: usize, len: usize| {
        image
            .get(at..at + len)
            .ok_or_else(|| "the kernel is too short for a bzImage".to_string())
    };
    let u16_at = |at| bytes(at, 2).map(|b| u16::from_le_bytes(b.try_into().unwrap()));
    let u32_at = |at| bytes(at, 4).map(|b| u32::from_le_bytes(b.try_into().unwrap()) as u64);
    let u64_at = |at| bytes(at, 8).map(|b| u64::from_le_bytes(b.try_into().unwrap()));

    if bytes(0x202, 4)? != b"HdrS" {
        return Err("the kernel is not a bzImage".into());
    }
    let protocol = u16_at(0x206)?;
    if protocol < MIN_PROTOCOL {
        return Err(format!(
            "the kernel's boot protocol {}.{} is older than 2.14",
            protocol >> 8,
            protocol & 0xff
        ));
    }
    let header_end = 0x202 + bytes(0x201, 1)?[0] as usize;
    if header_end < SETUP_HEADER_MIN {
        return Err("the kernel's setup header is shorter than protocol 2.14 defines".into());
    }
    if header_end > SETUP_HEADER_LIMIT {
        return Err("the kernel's setup header is longer than the zero page holds".into());
    }
    if bytes(0x211, 1)?[0] & LOADED_HIGH == 0 || u16_at(0x236)? & XLF_KERNEL_64 == 0 {
        return Err("the kernel is not a 64-bit kernel that runs from high memory".into());
    }
    let setup_sectors = match bytes(0x1f1, 1)?[0] {
        0 => 4,
        sectors => sectors as usize,
    };
    let code = image
        .get((setup_sectors + 1) * 512..)
        .filter(|code| code.len() as u64 > ENTRY_64)
        .ok_or("the kernel has no protected-mode code")?;
    let load_address = u64_at(0x258)?;
    let alignment = u32_at(0x230)?;
    if !alignment.is_power_of_two() || !load_address.is_multiple_of(alignment) {
        return Err("the kernel's load address is not aligned as the kernel requires".into());
    }
    let init_size = u32_at(0x260)?;
    if init_size < code.len() as u64 {
        return Err("the kernel needs less memory than its own size".into());
    }
    Ok(Kernel {
        setup_header: &image[0x1f1..header_end],
        code,
        load_address,
        init_size,
        cmdline_size: u32_at(0x238)?,
        initrd_addr_max: u32_at(0x22c)?,
    })
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// A bzImage with the setup header of Linux 6.18 and `code_len` bytes of protected-mode code.
    pub fn bzimage(code_len: usize) -> Vec<u8> {
        let mut image = vec![0u8; 2 * 512];
        image[0x1f1] = 1;
        image[0x200..0x202].copy_from_slice(&[0xeb, 0x6a]);
        image[0x202..0x206].copy_from_slice(b"HdrS");
        image[0x206..0x208].copy_from_slice(&0x020fu16.to_le_bytes());
        image[0x211] = LOADED_HIGH;
        image[0x22c..0x230].copy_from_slice(&0x7fff_ffffu32.to_le_bytes());
        image[0x230..0x234].copy_from_slice(&0x20_0000u32.to_le_bytes());
        image[0x234] = 1;
        image[0x236..0x238].copy_from_slice(&0x7fu16.to_le_bytes());
        image[0x238..0x23c].copy_from_slice(&2047u32.to_le_bytes());
        image[0x258..0x260].copy_from_slice(&0x100_0000u64.to_le_bytes());
        image[0x260..0x264].copy_from_slice(&0x18b_9000u32.to_le_bytes());
        image.extend((0..code_len).map(|i| (i % 251) as u8));
        image
    }

    #[test]
    fn reads_the_fields_that_the_image_uses() {
        let image = bzimage(0x34_2200);
        let kernel = parse(&image).unwrap();
        assert_eq!(kernel.setup_header, &image[0x1f1..0x26c]);
        assert_eq!(kernel.code, &image[1024..]);
        assert_eq!(kernel.load_address, 0x100_0000);
        assert_eq!(kernel.init_size, 0x18b_9000);
        assert_eq!(kernel.cmdline_size, 2047);
        assert_eq!(kernel.initrd_addr_max, 0x7fff_ffff);
    }

    #[test]
    fn refuses_a_kernel_that_it_cannot_start() {
        let refused = |change: fn(&mut Vec<u8>), reason: &str| {
            let mut image = bzimage(0x1000);
            change(&mut image);
            let Err(error) = parse(&image) else {
                panic!("{reason}")
            };
            assert!(error.contains(reason), "{error}");
        };
        refused(|image| image[0x202] = b'X', "not a bzImage");
        refused(|image| image.truncate(0x235), "too short");
        refused(|image| image[0x206] = 0x0d, "older than 2.14");
        refused(
            |image| image[0x201] = 0x90,
            "longer than the zero page holds",
        );
        refused(|image| image[0x201] = 0x65, "shorter than protocol 2.14");
        refused(|image| image[0x211] = 0, "64-bit kernel");
        refused(|image| image[0x236] = 0, "64-bit kernel");
        refused(|image| image.truncate(1024), "no protected-mode code");
        refused(
            |image| image.truncate(1024 + 0x200),
            "no protected-mode code",
        );
        refused(|image| image[0x258] = 0x10, "not aligned");
        refused(|image| image[0x230] = 0x30, "not aligned");
        refused(
            |image| image[0x260..0x264].fill(0),
            "less memory than its own size",
        );
    }
}
