//! The vCPUs' starting state (their VMSAs), the page tables that the first vCPU starts with and
//! the page that parks all the others.
//!
//! The first vCPU starts at Linux's 64-bit entry point in long mode, as the boot protocol
//! requires, on page tables that the launch measurement covers. From there Linux runs no CPUID
//! instruction before it has loaded the CPUID page that the processor's firmware checked. Its
//! 32-bit entry point reads the position of the encryption bit from the host first, and a host
//! that answers 0 makes it map all memory as shared without a check. The others halt in real mode
//! in the park page: Linux starts each one with a VMSA of its own through an AP creation request,
//! and a host that starts one early starts it in the halt loop.

use crate::layout::{GIB, LOW_RAM, PAGE, PAGE_TABLE_PAGES, PAGE_TABLES, PARK, ZERO_PAGE};
use igvm::snp_defs::{SevFeatures, SevSelector, SevVmsa};
use zerocopy::FromZeros;

/// `hlt; jmp` back to the `hlt`.
const HALT_LOOP: [u8; 3] = [0xf4, 0xeb, 0xfd];
const GDT: usize = 0x100;
/// The GDT of the boot protocol: `__BOOT_CS` (0x10), a 64-bit code segment, and `__BOOT_DS`
/// (0x18), both flat over 4 GiB.
const GDT_ENTRIES: [u64; 4] = [0, 0, 0x00af_9b00_0000_ffff, 0x00cf_9300_0000_ffff];
const BOOT_CS: u16 = 0x10;
const BOOT_DS: u16 = 0x18;

/// The protection enable, extension type, numeric error and paging bits.
const CR0_PE: u64 = 1 << 0;
const CR0_ET_NE: u64 = (1 << 4) | (1 << 5);
const CR0_PG: u64 = 1 << 31;
/// Long mode needs physical address extension.
const CR4_PAE: u64 = 1 << 5;
/// Machine checks on, as KVM makes them whatever the VMSA says, so that the measurement depends
/// on the image alone.
const CR4_MCE: u64 = 1 << 6;
/// The bit of RFLAGS that is always set. Interrupts stay off.
const RFLAGS_FIXED: u64 = 1 << 1;
/// Long mode enabled and active.
const EFER_LME_LMA: u64 = (1 << 8) | (1 << 10);
const EFER_SVME: u64 = 1 << 12;

/// A page table entry that is present and writable, and one that maps a 1 GiB page.
const ENTRY_TABLE: u64 = 0b11;
const ENTRY_GIB_PAGE: u64 = ENTRY_TABLE | (1 << 7);
/// The bit of a page table entry that marks memory as encrypted, where every processor with
/// SEV-SNP has it and where the host's launch command states it. On a processor that has it
/// elsewhere, this bit is a reserved address bit: the first access faults and the guest stops.
const ENCRYPTED: u64 = 1 << 51;

/// The first vCPU's page tables: the low memory at its own addresses, encrypted, in 1 GiB pages.
/// It holds everything that Linux reads before it makes its own tables.
pub fn page_tables() -> Vec<u8> {
    let mut pages = vec![0u8; (PAGE_TABLE_PAGES * PAGE) as usize];
    let mut put = |index: u64, entry: u64| {
        let at = (index * 8) as usize;
        pages[at..at + 8].copy_from_slice(&entry.to_le_bytes());
    };
    // The top table's first entry names the second page, whose entries each map 1 GiB.
    put(0, (PAGE_TABLES + PAGE) | ENTRY_TABLE | ENCRYPTED);
    for gib in 0..LOW_RAM.end / GIB {
        put(PAGE / 8 + gib, (gib * GIB) | ENTRY_GIB_PAGE | ENCRYPTED);
    }
    pages
}

/// SEV-SNP with Secure TSC, through which the guest reads a TSC frequency that the host cannot
/// change. The host refuses an image whose features its processor lacks.
pub fn features() -> SevFeatures {
    SevFeatures::new().with_snp(true).with_secure_tsc(true)
}

/// The park page: the halt loop at its start and the first vCPU's GDT after it.
pub fn park_page() -> Vec<u8> {
    let mut page = vec![0u8; PAGE as usize];
    page[..HALT_LOOP.len()].copy_from_slice(&HALT_LOOP);
    for (index, entry) in GDT_ENTRIES.iter().enumerate() {
        page[GDT + index * 8..GDT + index * 8 + 8].copy_from_slice(&entry.to_le_bytes());
    }
    page
}

/// The state that every vCPU starts with: the processor's reset values.
fn reset() -> SevVmsa {
    let mut vmsa = SevVmsa::new_zeroed();
    vmsa.cr4 = CR4_MCE;
    vmsa.rflags = RFLAGS_FIXED;
    vmsa.efer = EFER_SVME;
    vmsa.dr6 = 0xffff_0ff0;
    vmsa.dr7 = 0x400;
    vmsa.pat = 0x0007_0406_0007_0406;
    vmsa.xcr0 = 1;
    vmsa.x87_fcw = 0x37f;
    vmsa.mxcsr = 0x1f80;
    vmsa.sev_features = features();
    vmsa
}

/// The first vCPU, at Linux's 64-bit entry point.
pub fn first(entry: u64) -> SevVmsa {
    let mut vmsa = reset();
    vmsa.cr0 = CR0_PE | CR0_ET_NE | CR0_PG;
    vmsa.cr3 = PAGE_TABLES;
    vmsa.cr4 |= CR4_PAE;
    vmsa.efer |= EFER_LME_LMA;
    vmsa.cs = SevSelector {
        selector: BOOT_CS,
        attrib: 0xa9b,
        limit: u32::MAX,
        base: 0,
    };
    let data = SevSelector {
        selector: BOOT_DS,
        attrib: 0xc93,
        limit: u32::MAX,
        base: 0,
    };
    (vmsa.ds, vmsa.es, vmsa.ss, vmsa.fs, vmsa.gs) = (data, data, data, data, data);
    vmsa.tr = SevSelector {
        selector: 0,
        attrib: 0x8b,
        limit: 0xffff,
        base: 0,
    };
    vmsa.gdtr = SevSelector {
        selector: 0,
        attrib: 0,
        limit: (GDT_ENTRIES.len() * 8 - 1) as u32,
        base: PARK + GDT as u64,
    };
    vmsa.rip = entry;
    vmsa.rsi = ZERO_PAGE;
    vmsa
}

/// Every other vCPU, in the halt loop.
pub fn parked() -> SevVmsa {
    let mut vmsa = reset();
    vmsa.cr0 = CR0_ET_NE;
    vmsa.cs = SevSelector {
        selector: (PARK >> 4) as u16,
        attrib: 0x9b,
        limit: 0xffff,
        base: PARK,
    };
    let data = SevSelector {
        selector: 0,
        attrib: 0x93,
        limit: 0xffff,
        base: 0,
    };
    (vmsa.ds, vmsa.es, vmsa.ss, vmsa.fs, vmsa.gs) = (data, data, data, data, data);
    vmsa.tr = SevSelector {
        selector: 0,
        attrib: 0x83,
        limit: 0xffff,
        base: 0,
    };
    vmsa
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The cached state of a segment that a GDT entry loads, in the VMSA's packed attribute form.
    fn loaded(entry: u64, selector: u16) -> SevSelector {
        let limit = ((entry & 0xffff) | ((entry >> 32) & 0xf_0000)) as u32;
        let granular = entry & (1 << 55) != 0;
        SevSelector {
            selector,
            attrib: (((entry >> 40) & 0xff) | (((entry >> 52) & 0xf) << 8)) as u16,
            limit: if granular {
                (limit << 12) | 0xfff
            } else {
                limit
            },
            base: ((entry >> 16) & 0xff_ffff) | (((entry >> 56) & 0xff) << 24),
        }
    }

    #[test]
    fn starts_linux_as_the_64_bit_boot_protocol_requires() {
        let vmsa = first(0x100_0200);
        let park = park_page();
        let gdt = |selector: u16| {
            let at = GDT + selector as usize;
            u64::from_le_bytes(park[at..at + 8].try_into().unwrap())
        };
        // Long mode with paging on and interrupts off, in a 64-bit code segment.
        assert_eq!(vmsa.cr0, 0x8000_0031);
        assert_eq!(vmsa.cr4, CR4_PAE | CR4_MCE);
        assert_eq!(vmsa.efer, 0x1500);
        assert_eq!(vmsa.cr3, PAGE_TABLES);
        assert_eq!(vmsa.rflags & (1 << 9), 0);
        assert_eq!(vmsa.cs.attrib & 0x600, 0x200);
        // CS and the data segments hold what the GDT's entries load, so the segments stay the
        // same when Linux loads them again.
        assert_eq!(vmsa.gdtr.base, PARK + GDT as u64);
        assert_eq!(vmsa.gdtr.limit, 31);
        assert_eq!(vmsa.cs, loaded(gdt(0x10), 0x10));
        for segment in [vmsa.ds, vmsa.es, vmsa.ss] {
            assert_eq!(segment, loaded(gdt(0x18), 0x18));
        }
        assert_eq!((vmsa.cs.base, vmsa.cs.limit), (0, u32::MAX));
        // Execute and read for code, read and write for data.
        assert_eq!(vmsa.cs.attrib & 0xf, 0xb);
        assert_eq!(vmsa.ds.attrib & 0xf, 0x3);
        assert_eq!((vmsa.rip, vmsa.rsi), (0x100_0200, ZERO_PAGE));
        assert_eq!((vmsa.rbp, vmsa.rdi, vmsa.rbx), (0, 0, 0));
    }

    /// The address that the tables give `address`, and whether they call it encrypted, as the
    /// processor walks them from `cr3`. None for an address that they do not map.
    fn walk(tables: &[u8], cr3: u64, address: u64) -> Option<(u64, bool)> {
        let entry = |table: u64, index: u64| {
            let at = (table - PAGE_TABLES + index * 8) as usize;
            u64::from_le_bytes(tables[at..at + 8].try_into().unwrap())
        };
        let frame = |entry: u64| entry & 0x0007_ffff_ffff_f000;
        let top = entry(cr3, (address >> 39) & 0x1ff);
        if top & 1 == 0 || address >> 48 != 0 {
            return None;
        }
        // Each table entry is itself encrypted memory, and none is a page of its own.
        assert_eq!(top & (ENCRYPTED | (1 << 7)), ENCRYPTED);
        let leaf = entry(frame(top), (address >> 30) & 0x1ff);
        if leaf & 1 == 0 {
            return None;
        }
        assert_eq!(leaf & 0b1000_0010, 0b1000_0010, "a writable 1 GiB page");
        Some((frame(leaf) + (address & (GIB - 1)), leaf & ENCRYPTED != 0))
    }

    #[test]
    fn maps_the_low_memory_at_its_own_addresses_and_encrypted() {
        let tables = page_tables();
        let cr3 = first(0x100_0200).cr3;
        for address in [0, ZERO_PAGE, PARK, 0x100_0200, GIB, LOW_RAM.end - 1] {
            assert_eq!(
                walk(&tables, cr3, address),
                Some((address, true)),
                "{address:#x}"
            );
        }
        // Nothing above low memory: no device register and no memory that Linux has yet to accept.
        for address in [LOW_RAM.end, 4 * GIB, 511 * GIB, 512 * GIB, 1 << 47] {
            assert_eq!(walk(&tables, cr3, address), None, "{address:#x}");
        }
        let used = 1 + (LOW_RAM.end / GIB) as usize;
        let entries = tables
            .chunks(8)
            .filter(|entry| entry.iter().any(|&b| b != 0));
        assert_eq!(entries.count(), used);
    }

    #[test]
    fn parks_the_other_vcpus_in_the_halt_loop() {
        let vmsa = parked();
        let park = park_page();
        assert_eq!(vmsa.cr0 & 1, 0);
        assert_eq!(vmsa.cs.base + vmsa.rip, PARK);
        assert_eq!(vmsa.cs.selector as u64 * 16, vmsa.cs.base);
        assert_eq!(&park[..3], &[0xf4, 0xeb, 0xfd]);
        // The jump lands on the halt: a wakeup without Linux's AP creation request halts again.
        assert_eq!(3 + (park[2] as i8) as i64, 0);
    }

    #[test]
    fn gives_every_vcpu_the_state_that_kvm_measures() {
        for vmsa in [first(0x100_0000), parked()] {
            // KVM sets ET in CR0, MCE in CR4, SVME in EFER and bit 1 of RFLAGS in what it
            // measures, which these VMSAs hold already.
            assert!([0x8000_0031, 0x30].contains(&vmsa.cr0));
            assert_eq!(vmsa.cr4 & CR4_MCE, CR4_MCE);
            assert_eq!(vmsa.rflags & RFLAGS_FIXED, RFLAGS_FIXED);
            assert_eq!(vmsa.efer & EFER_SVME, EFER_SVME);
            assert_eq!(vmsa.sev_features, features());
            assert!(vmsa.sev_features.snp() && vmsa.sev_features.secure_tsc());
            assert_eq!(vmsa.vmpl, 0);
            assert_eq!(vmsa.virtual_tom, 0);
        }
    }
}
