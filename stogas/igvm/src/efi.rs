//! The EFI system table that Linux reads in place of firmware's. It offers no boot or runtime
//! services: its configuration table points Linux at the SEV-SNP secrets and CPUID pages, and at
//! the bitmap of the memory that Linux must accept before use. Linux finds the table and the EFI
//! memory map through the zero page.

use crate::layout::{CPUID, EFI, EFI_PAGES, PAGE, Plan, SECRETS, UNIT};

const SYSTEM_TABLE: usize = 0x000;
const VENDOR: usize = 0x080;
const CONFIGURATION: usize = 0x0a0;
const CC_BLOB: usize = 0x100;
const UNACCEPTED: usize = 0x200;
const MEMORY_MAP: usize = 0x800;

/// The address of the EFI memory map, which the zero page gives.
pub const MEMORY_MAP_ADDRESS: u64 = EFI + MEMORY_MAP as u64;
/// The size of an EFI memory descriptor, which has no padding here.
pub const DESCRIPTOR_SIZE: usize = 40;
pub const DESCRIPTOR_VERSION: u32 = 1;

/// "IBI SYST"
const SYSTEM_TABLE_SIGNATURE: u64 = 0x5453_5953_2049_4249;
/// UEFI 2.7, the first version that has unaccepted memory in its memory map.
const SYSTEM_TABLE_REVISION: u32 = (2 << 16) | 70;
const SYSTEM_TABLE_SIZE: usize = 120;
const CONFIGURATION_ENTRY_SIZE: usize = 24;
/// Linux's `EFI_CC_BLOB_GUID`: the SEV-SNP secrets and CPUID pages.
const CC_BLOB_GUID: [u8; 16] = guid(
    0x067b_1f5f,
    0xcf26,
    0x44c5,
    [0x85, 0x54, 0x93, 0xd7, 0x77, 0x91, 0x2d, 0x42],
);
/// Linux's `LINUX_EFI_UNACCEPTED_MEM_TABLE_GUID`: the bitmap of memory that is not accepted yet.
const UNACCEPTED_GUID: [u8; 16] = guid(
    0xd5d1_de3c,
    0x105c,
    0x44f9,
    [0x9e, 0xa9, 0xbc, 0xef, 0x98, 0x12, 0x00, 0x31],
);
/// "AMDE", the magic number of Linux's `struct cc_blob_sev_info`.
const CC_BLOB_MAGIC: u32 = 0x4544_4d41;
const EFI_MEMORY_WB: u64 = 0x8;

const fn guid(a: u32, b: u16, c: u16, d: [u8; 8]) -> [u8; 16] {
    let (a, b, c) = (a.to_le_bytes(), b.to_le_bytes(), c.to_le_bytes());
    [
        a[0], a[1], a[2], a[3], b[0], b[1], c[0], c[1], d[0], d[1], d[2], d[3], d[4], d[5], d[6],
        d[7],
    ]
}

/// The EFI pages, and the size of the memory map in them.
pub fn pages(plan: &Plan) -> Result<(Vec<u8>, u32), String> {
    let size = (EFI_PAGES * PAGE) as usize;
    let mut pages = vec![0u8; size];
    let mut put = |at: usize, bytes: &[u8]| pages[at..at + bytes.len()].copy_from_slice(bytes);

    put(SYSTEM_TABLE, &SYSTEM_TABLE_SIGNATURE.to_le_bytes());
    put(SYSTEM_TABLE + 8, &SYSTEM_TABLE_REVISION.to_le_bytes());
    put(SYSTEM_TABLE + 12, &(SYSTEM_TABLE_SIZE as u32).to_le_bytes());
    put(SYSTEM_TABLE + 24, &(EFI + VENDOR as u64).to_le_bytes());
    put(SYSTEM_TABLE + 104, &2u32.to_le_bytes());
    put(
        SYSTEM_TABLE + 112,
        &(EFI + CONFIGURATION as u64).to_le_bytes(),
    );
    let vendor: Vec<u8> = "Stogas".encode_utf16().flat_map(u16::to_le_bytes).collect();
    put(VENDOR, &vendor);

    for (index, (guid, table)) in [(CC_BLOB_GUID, CC_BLOB), (UNACCEPTED_GUID, UNACCEPTED)]
        .iter()
        .enumerate()
    {
        let entry = CONFIGURATION + index * CONFIGURATION_ENTRY_SIZE;
        put(entry, guid);
        put(entry + 16, &(EFI + *table as u64).to_le_bytes());
    }

    put(CC_BLOB, &CC_BLOB_MAGIC.to_le_bytes());
    put(CC_BLOB + 4, &1u16.to_le_bytes());
    put(CC_BLOB + 8, &SECRETS.to_le_bytes());
    put(CC_BLOB + 16, &(PAGE as u32).to_le_bytes());
    put(CC_BLOB + 24, &CPUID.to_le_bytes());
    put(CC_BLOB + 32, &(PAGE as u32).to_le_bytes());

    let bitmap = plan.unaccepted_bitmap();
    put(UNACCEPTED, &1u32.to_le_bytes());
    put(UNACCEPTED + 4, &(UNIT as u32).to_le_bytes());
    put(UNACCEPTED + 16, &(bitmap.len() as u64).to_le_bytes());
    if UNACCEPTED + 24 + bitmap.len() > MEMORY_MAP {
        return Err("the bitmap of unaccepted memory does not fit its page".into());
    }
    put(UNACCEPTED + 24, &bitmap);

    let map = plan.efi_memory_map();
    let map_size = map.len() * DESCRIPTOR_SIZE;
    if MEMORY_MAP + map_size > size {
        return Err("the EFI memory map does not fit its pages".into());
    }
    for (index, (kind, start, count)) in map.iter().enumerate() {
        let descriptor = MEMORY_MAP + index * DESCRIPTOR_SIZE;
        put(descriptor, &(*kind as u32).to_le_bytes());
        put(descriptor + 8, &start.to_le_bytes());
        put(descriptor + 24, &count.to_le_bytes());
        put(descriptor + 32, &EFI_MEMORY_WB.to_le_bytes());
    }

    let crc = crc32fast::hash(&pages[SYSTEM_TABLE..SYSTEM_TABLE + SYSTEM_TABLE_SIZE]);
    pages[SYSTEM_TABLE + 16..SYSTEM_TABLE + 20].copy_from_slice(&crc.to_le_bytes());
    Ok((pages, map_size as u32))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kernel::{parse, tests::bzimage};
    use crate::layout::{Efi, plan};

    fn read<const N: usize>(pages: &[u8], at: usize) -> [u8; N] {
        pages[at..at + N].try_into().unwrap()
    }
    fn u32_at(pages: &[u8], at: usize) -> u32 {
        u32::from_le_bytes(read(pages, at))
    }
    fn u64_at(pages: &[u8], at: usize) -> u64 {
        u64::from_le_bytes(read(pages, at))
    }
    /// The offset in the pages of an address in them.
    fn offset(address: u64) -> usize {
        assert!(
            (EFI..EFI + EFI_PAGES * PAGE).contains(&address),
            "{address:#x}"
        );
        (address - EFI) as usize
    }

    #[test]
    fn writes_the_system_table_that_linux_reads() {
        let image = bzimage(0x34_2200);
        let plan = plan(&parse(&image).unwrap(), 0x1e5_4321).unwrap();
        let (pages, size) = pages(&plan).unwrap();

        // The header, as Linux's efi_systab_check_header reads it, with a correct CRC.
        assert_eq!(&pages[0..8], b"IBI SYST");
        assert_eq!(u32_at(&pages, 8), 0x0002_0046);
        let mut header = pages[..SYSTEM_TABLE_SIZE].to_vec();
        header[16..20].fill(0);
        assert_eq!(u32_at(&pages, 16), crc32fast::hash(&header));
        // No console, runtime services or boot services.
        assert!(pages[40..104].iter().all(|&byte| byte == 0));
        let vendor = offset(u64_at(&pages, 24));
        let name: Vec<u16> = pages[vendor..vendor + 14]
            .chunks(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        assert_eq!(String::from_utf16(&name).unwrap(), "Stogas\0");

        let tables = offset(u64_at(&pages, 112));
        assert_eq!(u32_at(&pages, 104), 2);
        let entry = |index: usize| {
            let at = tables + index * CONFIGURATION_ENTRY_SIZE;
            (read::<16>(&pages, at), offset(u64_at(&pages, at + 16)))
        };

        // EFI_CC_BLOB_GUID: 067b1f5f-cf26-44c5-8554-93d777912d42, in EFI's mixed byte order.
        let (guid, blob) = entry(0);
        assert_eq!(
            guid,
            [
                0x5f, 0x1f, 0x7b, 0x06, 0x26, 0xcf, 0xc5, 0x44, 0x85, 0x54, 0x93, 0xd7, 0x77, 0x91,
                0x2d, 0x42
            ]
        );
        assert_eq!(&pages[blob..blob + 4], b"AMDE");
        assert_eq!(u32_at(&pages, blob + 4), 1);
        assert_eq!(
            (u64_at(&pages, blob + 8), u32_at(&pages, blob + 16)),
            (SECRETS, 0x1000)
        );
        assert_eq!(
            (u64_at(&pages, blob + 24), u32_at(&pages, blob + 32)),
            (CPUID, 0x1000)
        );

        // LINUX_EFI_UNACCEPTED_MEM_TABLE_GUID: d5d1de3c-105c-44f9-9ea9-bcef98120031.
        let (guid, table) = entry(1);
        assert_eq!(
            guid,
            [
                0x3c, 0xde, 0xd1, 0xd5, 0x5c, 0x10, 0xf9, 0x44, 0x9e, 0xa9, 0xbc, 0xef, 0x98, 0x12,
                0x00, 0x31
            ]
        );
        assert_eq!(u32_at(&pages, table), 1);
        assert_eq!(u32_at(&pages, table + 4), 0x20_0000);
        assert_eq!(u64_at(&pages, table + 8), 0);
        let bitmap = plan.unaccepted_bitmap();
        assert_eq!(u64_at(&pages, table + 16), bitmap.len() as u64);
        assert_eq!(&pages[table + 24..table + 24 + bitmap.len()], &bitmap[..]);

        let map = plan.efi_memory_map();
        assert_eq!(size as usize, map.len() * DESCRIPTOR_SIZE);
        let at = offset(MEMORY_MAP_ADDRESS);
        for (index, (kind, start, count)) in map.iter().enumerate() {
            let descriptor = at + index * DESCRIPTOR_SIZE;
            assert_eq!(u32_at(&pages, descriptor), *kind as u32);
            assert_eq!(u64_at(&pages, descriptor + 8), *start);
            assert_eq!(u64_at(&pages, descriptor + 16), 0);
            assert_eq!(u64_at(&pages, descriptor + 24), *count);
            assert_eq!(u64_at(&pages, descriptor + 32), EFI_MEMORY_WB);
        }
        assert_eq!(
            u32_at(&pages, at + 4 * DESCRIPTOR_SIZE),
            Efi::Unaccepted as u32
        );
        assert!(pages[at + size as usize..].iter().all(|&byte| byte == 0));
    }
}
