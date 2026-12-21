//! Where the image puts each part in guest memory, and what the guest's memory maps say about
//! each range of it.

use crate::kernel::Kernel;
use std::ops::Range;

pub const PAGE: u64 = 0x1000;
/// The unit in which Linux accepts memory. The image measures whole units, which Linux finds
/// accepted, and leaves every other unit of RAM for Linux to accept when it first uses it.
pub const UNIT: u64 = 0x20_0000;
/// The guest's memory size and vCPU count, which the host must give the guest. The memory maps
/// describe this memory, and the launch measurement covers one VMSA for each vCPU.
pub const MEMORY_MIB: u64 = 16_384;
pub const VCPUS: u16 = 4;

const MIB: u64 = 1 << 20;
pub const GIB: u64 = 1 << 30;
/// RAM as QEMU's q35 machine places 16 GiB: 2 GiB below the PCI hole and the rest from 4 GiB.
pub const LOW_RAM: Range<u64> = 0..2 * GIB;
pub const HIGH_RAM: Range<u64> = 4 * GIB..18 * GIB;

/// The pages that the image fills below 640 KiB. Linux copies the zero page and the command line
/// before it allocates memory, and keeps the first 64 KiB and the range from `PARK` out of its
/// allocator.
pub const ZERO_PAGE: u64 = 0x7000;
pub const CMDLINE: u64 = 0x8000;
/// The page tables that the first vCPU starts Linux with. Linux replaces them with its own
/// before it allocates memory.
pub const PAGE_TABLES: u64 = 0x9000;
pub const PAGE_TABLE_PAGES: u64 = 2;
/// The code that parks each vCPU but the first until Linux starts it, and the GDT that the first
/// vCPU starts Linux with.
pub const PARK: u64 = 0x9a000;
pub const SECRETS: u64 = 0x9b000;
pub const CPUID: u64 = 0x9c000;
/// The EFI system table and what it points to, over two pages.
pub const EFI: u64 = 0x9d000;
pub const EFI_PAGES: u64 = 2;
pub const ACPI: u64 = 0x9f000;
/// Video memory and ROMs on a PC, which are not RAM and which the image leaves out.
pub const LEGACY: Range<u64> = 0xa_0000..MIB;

const _: () = {
    assert!(MEMORY_MIB * MIB == (LOW_RAM.end - LOW_RAM.start) + (HIGH_RAM.end - HIGH_RAM.start));
    assert!(ZERO_PAGE + PAGE <= CMDLINE && CMDLINE + PAGE <= PAGE_TABLES);
    assert!(PAGE_TABLES + PAGE_TABLE_PAGES * PAGE <= 0x1_0000);
    assert!(LOW_RAM.start == 0 && LOW_RAM.end.is_multiple_of(GIB));
    assert!(PARK + PAGE == SECRETS && SECRETS + PAGE == CPUID && CPUID + PAGE == EFI);
    assert!(EFI + EFI_PAGES * PAGE == ACPI && ACPI + PAGE == LEGACY.start);
    assert!(LEGACY.end <= UNIT && UNIT <= LOW_RAM.end && LOW_RAM.end.is_multiple_of(UNIT));
    assert!(HIGH_RAM.start.is_multiple_of(UNIT) && HIGH_RAM.end.is_multiple_of(UNIT));
};

/// A type of range in the E820 map, which Linux reads first.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u32)]
pub enum E820 {
    Ram = 1,
    Reserved = 2,
    Acpi = 3,
}

/// A type of range in the EFI memory map, which says which RAM Linux must accept before use.
/// Linux places its decompressed kernel from this map, so it describes the same memory as the
/// E820 map.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u32)]
pub enum Efi {
    Reserved = 0,
    LoaderData = 2,
    Conventional = 7,
    AcpiReclaim = 9,
    Unaccepted = 15,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Region {
    pub range: Range<u64>,
    pub e820: E820,
    pub efi: Efi,
}

pub struct Plan {
    /// The kernel's protected-mode code, at the kernel's load address.
    pub kernel: Range<u64>,
    pub initramfs: Range<u64>,
    /// The units that the image measures, sorted and merged.
    pub accepted: Vec<Range<u64>>,
    /// Every range below the end of RAM that the memory maps describe, in order.
    pub regions: Vec<Region>,
}

pub fn plan(kernel: &Kernel, initramfs_len: u64) -> Result<Plan, String> {
    let load = kernel.load_address;
    if load < UNIT || !load.is_multiple_of(UNIT) {
        return Err("the kernel's load address is not a 2 MiB unit above the first".into());
    }
    // Linux runs from this memory until it has decompressed itself: it moves its compressed copy
    // to the end and builds its page tables there, before it can accept memory.
    let kernel_memory = load..load + kernel.init_size;
    let initramfs_start = kernel_memory.end.next_multiple_of(UNIT);
    let initramfs = initramfs_start..initramfs_start + initramfs_len;
    if initramfs.is_empty() {
        return Err("the initramfs is empty".into());
    }
    // Linux reads up to a word past the end of a page when it reads a string, so it accepts one
    // unit more than it uses. It frees the initramfs's pages without that step, so the image
    // measures the unit after them.
    let initramfs_units = units(&initramfs).start..units(&initramfs).end + UNIT;
    if initramfs_units.end > LOW_RAM.end {
        return Err("the kernel and initramfs do not fit below 2 GiB".into());
    }
    if initramfs.end - 1 > kernel.initrd_addr_max {
        return Err("the initramfs ends above the highest address that the kernel reads".into());
    }
    let accepted = merge(vec![0..UNIT, units(&kernel_memory), initramfs_units]);
    let code = load..load + kernel.code.len() as u64;

    let mut regions = vec![
        Region {
            range: 0..PARK,
            e820: E820::Ram,
            efi: Efi::Conventional,
        },
        Region {
            range: PARK..ACPI,
            e820: E820::Reserved,
            efi: Efi::Reserved,
        },
        Region {
            range: ACPI..LEGACY.start,
            e820: E820::Acpi,
            efi: Efi::AcpiReclaim,
        },
    ];
    let pages = |range: &Range<u64>| range.start..range.end.next_multiple_of(PAGE);
    let mut cuts: Vec<u64> = [pages(&code), pages(&initramfs)]
        .iter()
        .chain(&accepted)
        .flat_map(|range| [range.start, range.end])
        .collect();
    cuts.sort_unstable();
    for bank in [LEGACY.end..LOW_RAM.end, HIGH_RAM] {
        let mut start = bank.start;
        for end in cuts
            .iter()
            .copied()
            .filter(|&at| at > bank.start && at < bank.end)
            .chain([bank.end])
        {
            if end == start {
                continue;
            }
            let range = start..end;
            let within = |outer: &Range<u64>| outer.start <= range.start && range.end <= outer.end;
            let efi = if within(&pages(&code)) || within(&pages(&initramfs)) {
                Efi::LoaderData
            } else if accepted.iter().any(within) {
                Efi::Conventional
            } else {
                Efi::Unaccepted
            };
            regions.push(Region {
                range,
                e820: E820::Ram,
                efi,
            });
            start = end;
        }
    }
    Ok(Plan {
        kernel: code,
        initramfs,
        accepted,
        regions,
    })
}

impl Plan {
    /// The E820 map: start, length and type of each range, with neighbors of one type merged.
    pub fn e820(&self) -> Vec<(u64, u64, E820)> {
        let mut map: Vec<(u64, u64, E820)> = Vec::new();
        for region in &self.regions {
            let length = region.range.end - region.range.start;
            match map.last_mut() {
                Some((start, len, kind))
                    if *kind == region.e820 && *start + *len == region.range.start =>
                {
                    *len += length
                }
                _ => map.push((region.range.start, length, region.e820)),
            }
        }
        map
    }

    /// The EFI memory map: type, start and page count of each range, with neighbors of one type
    /// merged.
    pub fn efi_memory_map(&self) -> Vec<(Efi, u64, u64)> {
        let mut map: Vec<(Efi, u64, u64)> = Vec::new();
        for region in &self.regions {
            let pages = (region.range.end - region.range.start) / PAGE;
            match map.last_mut() {
                Some((kind, start, count))
                    if *kind == region.efi && *start + *count * PAGE == region.range.start =>
                {
                    *count += pages
                }
                _ => map.push((region.efi, region.range.start, pages)),
            }
        }
        map
    }

    /// One bit for each unit from address 0 to the end of RAM, set for each unit of RAM that
    /// Linux must accept before use.
    pub fn unaccepted_bitmap(&self) -> Vec<u8> {
        let mut bitmap = vec![0u8; (HIGH_RAM.end / UNIT).div_ceil(8) as usize];
        for bank in [LOW_RAM, HIGH_RAM] {
            for unit in (bank.start..bank.end).step_by(UNIT as usize) {
                if !self.accepted.iter().any(|range| range.contains(&unit)) {
                    let bit = (unit / UNIT) as usize;
                    bitmap[bit / 8] |= 1 << (bit % 8);
                }
            }
        }
        bitmap
    }
}

/// The units that a range touches.
fn units(range: &Range<u64>) -> Range<u64> {
    range.start / UNIT * UNIT..range.end.next_multiple_of(UNIT)
}

fn merge(mut ranges: Vec<Range<u64>>) -> Vec<Range<u64>> {
    ranges.sort_by_key(|range| range.start);
    let mut merged: Vec<Range<u64>> = Vec::new();
    for range in ranges {
        match merged.last_mut() {
            Some(last) if last.end >= range.start => last.end = last.end.max(range.end),
            _ => merged.push(range),
        }
    }
    merged
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kernel::{parse, tests::bzimage};

    const INITRAMFS: u64 = 0x1e5_4321;

    fn planned() -> Plan {
        plan(&parse(&bzimage(0x34_2200)).unwrap(), INITRAMFS).unwrap()
    }

    #[test]
    fn measures_the_first_unit_the_kernel_memory_and_the_initramfs() {
        let plan = planned();
        assert_eq!(plan.kernel, 0x100_0000..0x134_2200);
        // The kernel's memory ends at 0x28b_9000, so the initramfs starts at the next unit.
        assert_eq!(plan.initramfs, 0x2a0_0000..0x2a0_0000 + INITRAMFS);
        // 13 units for the kernel, 16 for the initramfs and the one after it, which touch.
        assert_eq!(plan.accepted, vec![0..UNIT, 0x100_0000..0x4c0_0000]);
    }

    #[test]
    fn measures_the_unit_after_the_initramfs() {
        let image = bzimage(0x34_2200);
        let kernel = parse(&image).unwrap();
        // An initramfs that ends in the last page of a unit is the case that needs it: Linux
        // later uses that page next to a unit that nothing has accepted.
        for len in [1, UNIT - PAGE, UNIT - 1, UNIT, UNIT + 1] {
            let plan = plan(&kernel, len).unwrap();
            let end = plan.initramfs.end.next_multiple_of(UNIT);
            assert_eq!(plan.accepted.last().unwrap().end, end + UNIT, "{len:#x}");
            let unaccepted = plan.unaccepted_bitmap();
            let unit = (end / UNIT) as usize;
            assert_eq!(unaccepted[unit / 8] & (1 << (unit % 8)), 0, "{len:#x}");
            let next = unit + 1;
            assert_ne!(unaccepted[next / 8] & (1 << (next % 8)), 0, "{len:#x}");
        }
    }

    #[test]
    fn describes_each_byte_of_memory_once_and_in_order() {
        let plan = planned();
        let mut at = 0;
        for region in &plan.regions {
            if region.range.start == HIGH_RAM.start {
                assert_eq!(at, LOW_RAM.end);
            } else if region.range.start == LEGACY.end {
                assert_eq!(at, LEGACY.start);
            } else {
                assert_eq!(region.range.start, at);
            }
            assert!(region.range.start < region.range.end);
            assert_eq!(region.range.start % PAGE, 0);
            assert_eq!(region.range.end % PAGE, 0);
            at = region.range.end;
        }
        assert_eq!(at, HIGH_RAM.end);
        let ram: u64 = plan
            .e820()
            .iter()
            .filter(|(_, _, kind)| *kind == E820::Ram)
            .map(|(_, len, _)| len)
            .sum();
        // RAM is the 16 GiB less the pages that the image reserves and the legacy range.
        assert_eq!(ram, MEMORY_MIB * MIB - (LEGACY.end - PARK));
    }

    #[test]
    fn writes_the_maps_that_linux_reads() {
        let plan = planned();
        assert_eq!(
            plan.e820(),
            vec![
                (0, PARK, E820::Ram),
                (PARK, ACPI - PARK, E820::Reserved),
                (ACPI, PAGE, E820::Acpi),
                (MIB, LOW_RAM.end - MIB, E820::Ram),
                (HIGH_RAM.start, HIGH_RAM.end - HIGH_RAM.start, E820::Ram),
            ]
        );
        let initramfs_pages_end = (0x2a0_0000 + INITRAMFS).next_multiple_of(PAGE);
        assert_eq!(
            plan.efi_memory_map(),
            vec![
                (Efi::Conventional, 0, PARK / PAGE),
                (Efi::Reserved, PARK, (ACPI - PARK) / PAGE),
                (Efi::AcpiReclaim, ACPI, 1),
                (Efi::Conventional, MIB, (UNIT - MIB) / PAGE),
                (Efi::Unaccepted, UNIT, (0x100_0000 - UNIT) / PAGE),
                (
                    Efi::LoaderData,
                    0x100_0000,
                    (0x134_3000 - 0x100_0000) / PAGE
                ),
                (
                    Efi::Conventional,
                    0x134_3000,
                    (0x2a0_0000 - 0x134_3000) / PAGE
                ),
                (
                    Efi::LoaderData,
                    0x2a0_0000,
                    (initramfs_pages_end - 0x2a0_0000) / PAGE
                ),
                (
                    Efi::Conventional,
                    initramfs_pages_end,
                    (0x4c0_0000 - initramfs_pages_end) / PAGE
                ),
                (
                    Efi::Unaccepted,
                    0x4c0_0000,
                    (LOW_RAM.end - 0x4c0_0000) / PAGE
                ),
                (
                    Efi::Unaccepted,
                    HIGH_RAM.start,
                    (HIGH_RAM.end - HIGH_RAM.start) / PAGE
                ),
            ]
        );
    }

    #[test]
    fn marks_every_unit_of_ram_that_the_image_does_not_measure() {
        let plan = planned();
        let bitmap = plan.unaccepted_bitmap();
        assert_eq!(bitmap.len(), 1152);
        let unaccepted = |unit: u64| bitmap[(unit / 8) as usize] & (1 << (unit % 8)) != 0;
        let units = HIGH_RAM.end / UNIT;
        for unit in 0..units {
            let at = unit * UNIT;
            let ram = LOW_RAM.contains(&at) || HIGH_RAM.contains(&at);
            let measured = plan.accepted.iter().any(|range| range.contains(&at));
            assert_eq!(unaccepted(unit), ram && !measured, "unit {unit}");
        }
        assert_eq!(
            (0..units).filter(|&unit| unaccepted(unit)).count(),
            8192 - 1 - 13 - 17
        );
    }

    #[test]
    fn refuses_a_layout_that_does_not_fit() {
        let image = bzimage(0x1000);
        let kernel = parse(&image).unwrap();
        assert!(plan(&kernel, 0).err().unwrap().contains("empty"));
        assert!(
            plan(&kernel, LOW_RAM.end)
                .err()
                .unwrap()
                .contains("below 2 GiB")
        );
        // The initramfs starts at 0x2a0_0000 after this kernel. Its last unit may end one unit
        // below the end of low memory and no higher.
        let room = LOW_RAM.end - 0x2a0_0000 - UNIT;
        let mut high = image.clone();
        high[0x22c..0x230].copy_from_slice(&u32::MAX.to_le_bytes());
        let kernel_high = parse(&high).unwrap();
        assert!(plan(&kernel_high, room).is_ok());
        assert!(
            plan(&kernel_high, room + 1)
                .err()
                .unwrap()
                .contains("below 2 GiB")
        );
        let mut low = image.clone();
        low[0x22c..0x230].copy_from_slice(&0x0300_0000u32.to_le_bytes());
        let error = plan(&parse(&low).unwrap(), 0x100_0000).err().unwrap();
        assert!(error.contains("highest address"), "{error}");
        let mut first = image.clone();
        first[0x258..0x260].copy_from_slice(&0u64.to_le_bytes());
        assert!(
            plan(&parse(&first).unwrap(), 1)
                .err()
                .unwrap()
                .contains("2 MiB unit")
        );
    }
}
