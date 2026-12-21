//! The image: every page that the guest starts with, in address order and all measured, then one
//! VMSA for each vCPU. The builder measures the file that it wrote, so the measurement that it
//! prints is the measurement of those bytes.

use crate::layout::{
    ACPI, CMDLINE, CPUID, EFI, LEGACY, PAGE, PAGE_TABLES, PARK, Plan, SECRETS, VCPUS, ZERO_PAGE,
};
use crate::{acpi, boot, efi, kernel, layout, measure, vmsa};
use igvm::{IgvmDirectiveHeader, IgvmFile, IgvmPlatformHeader, IgvmRevision};
use igvm_defs::{
    IGVM_VHS_SUPPORTED_PLATFORM, IgvmPageDataFlags, IgvmPageDataType, IgvmPlatformType,
};
use std::collections::BTreeMap;

pub struct Inputs<'a> {
    pub kernel: &'a [u8],
    pub initramfs: &'a [u8],
    pub cmdline: &'a str,
    pub dsdt: &'a [u8],
}

pub struct Image {
    pub file: Vec<u8>,
    pub measurement: [u8; 48],
}

/// Each page by address, with its type and contents. Empty contents are a page of zeros, which
/// the file stores without bytes.
#[derive(Default)]
struct Pages(BTreeMap<u64, (IgvmPageDataType, Vec<u8>)>);

impl Pages {
    fn insert(
        &mut self,
        gpa: u64,
        data_type: IgvmPageDataType,
        data: Vec<u8>,
    ) -> Result<(), String> {
        match self.0.insert(gpa, (data_type, data)) {
            None => Ok(()),
            Some(_) => Err(format!("two parts of the image use page {gpa:#x}")),
        }
    }

    /// The bytes in pages from `gpa`, the last page filled up with zeros.
    fn bytes(&mut self, gpa: u64, bytes: &[u8]) -> Result<(), String> {
        for (index, chunk) in bytes.chunks(PAGE as usize).enumerate() {
            let mut page = chunk.to_vec();
            page.resize(PAGE as usize, 0);
            self.insert(gpa + index as u64 * PAGE, IgvmPageDataType::NORMAL, page)?;
        }
        Ok(())
    }
}

pub fn build(inputs: &Inputs) -> Result<Image, String> {
    let kernel = kernel::parse(inputs.kernel)?;
    let plan = layout::plan(&kernel, inputs.initramfs.len() as u64)?;
    let (efi_pages, efi_memory_map_size) = efi::pages(&plan)?;

    let mut pages = Pages::default();
    pages.bytes(
        ZERO_PAGE,
        &boot::zero_page(&kernel, &plan, efi_memory_map_size)?,
    )?;
    pages.bytes(CMDLINE, &boot::cmdline(&kernel, inputs.cmdline)?)?;
    pages.bytes(PAGE_TABLES, &vmsa::page_tables())?;
    pages.bytes(PARK, &vmsa::park_page())?;
    pages.insert(SECRETS, IgvmPageDataType::SECRETS, Vec::new())?;
    pages.insert(CPUID, IgvmPageDataType::CPUID_DATA, Vec::new())?;
    pages.bytes(EFI, &efi_pages)?;
    pages.bytes(ACPI, &acpi::page(inputs.dsdt)?)?;
    pages.bytes(plan.kernel.start, kernel.code)?;
    pages.bytes(plan.initramfs.start, inputs.initramfs)?;
    check_accepted(&plan, &pages)?;
    // Linux uses the measured units without accepting them, so the rest of each holds zeros.
    for unit in &plan.accepted {
        for gpa in (unit.start..unit.end)
            .step_by(PAGE as usize)
            .filter(|gpa| !LEGACY.contains(gpa))
        {
            pages
                .0
                .entry(gpa)
                .or_insert((IgvmPageDataType::NORMAL, Vec::new()));
        }
    }

    let mut directives: Vec<IgvmDirectiveHeader> = pages
        .0
        .into_iter()
        .map(|(gpa, (data_type, data))| IgvmDirectiveHeader::PageData {
            gpa,
            compatibility_mask: 1,
            flags: IgvmPageDataFlags::new(),
            data_type,
            data,
        })
        .collect();
    for vp_index in 0..VCPUS {
        let state = if vp_index == 0 {
            vmsa::first(plan.kernel.start + kernel::ENTRY_64)
        } else {
            vmsa::parked()
        };
        directives.push(IgvmDirectiveHeader::SnpVpContext {
            gpa: measure::VMSA_GPA,
            compatibility_mask: 1,
            vp_index,
            vmsa: Box::new(state),
        });
    }
    let platform = IgvmPlatformHeader::SupportedPlatform(IGVM_VHS_SUPPORTED_PLATFORM {
        compatibility_mask: 1,
        highest_vtl: 0,
        platform_type: IgvmPlatformType::SEV_SNP,
        platform_version: 1,
        shared_gpa_boundary: 0,
    });
    let mut file = Vec::new();
    IgvmFile::new(IgvmRevision::V1, vec![platform], Vec::new(), directives)
        .and_then(|image| image.serialize(&mut file))
        .map_err(|error| format!("the IGVM file is not valid: {error}"))?;
    let written = IgvmFile::new_from_binary(&file, None)
        .map_err(|error| format!("the IGVM file does not read back: {error}"))?;
    let measurement = measure::measure(&written)?;
    Ok(Image { file, measurement })
}

/// Linux finds each measured page in a unit that the memory maps call accepted. It would accept
/// a measured page in any other unit again, and the processor refuses that.
fn check_accepted(plan: &Plan, pages: &Pages) -> Result<(), String> {
    match pages
        .0
        .keys()
        .find(|gpa| LEGACY.contains(gpa) || !plan.accepted.iter().any(|unit| unit.contains(gpa)))
    {
        Some(gpa) => Err(format!(
            "page {gpa:#x} is outside the memory that Linux finds accepted"
        )),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acpi::tests::dsdt;
    use crate::kernel::tests::bzimage;
    use crate::layout::UNIT;
    use std::collections::BTreeSet;

    /// An initramfs whose bytes all differ from their neighbors' pages, so that a page in the
    /// wrong place changes the measurement.
    fn initramfs() -> Vec<u8> {
        (0..0x1e5_4321u32).map(|i| (i % 253) as u8).collect()
    }

    fn image() -> Image {
        build(&Inputs {
            kernel: &bzimage(0x34_2200),
            initramfs: &initramfs(),
            cmdline: "console=ttyS0 panic=-1",
            dsdt: &dsdt(),
        })
        .unwrap()
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn measures_the_image_as_igvmmeasure_does() {
        // igvmmeasure --check-kvm measure --bare, from the COCONUT-SVSM project, on the image that
        // these inputs make. The digest changes with every byte of the image.
        assert_eq!(
            hex(&image().measurement),
            "a025de5b567e9c1f7dffc762474c8dcfcc1b371cc51f7dbee5e46163df2dd581d88cb482a524a44c45d79d17be855954"
        );
    }

    #[test]
    fn builds_the_same_file_again_and_another_measurement_from_any_other_input() {
        let kernel = bzimage(0x1000);
        let initramfs = vec![7u8; 0x2fff];
        let table = dsdt();
        let build_with = |kernel: &[u8], initramfs: &[u8], cmdline: &str, dsdt: &[u8]| {
            build(&Inputs {
                kernel,
                initramfs,
                cmdline,
                dsdt,
            })
            .unwrap()
        };
        let image = build_with(&kernel, &initramfs, "console=ttyS0", &table);
        let again = build_with(&kernel, &initramfs, "console=ttyS0", &table);
        assert_eq!(again.file, image.file);

        let mut other_kernel = kernel.clone();
        *other_kernel.last_mut().unwrap() ^= 1;
        let mut other_initramfs = initramfs.clone();
        *other_initramfs.last_mut().unwrap() ^= 1;
        // One more zero byte fills the last page with the same bytes, and changes only the
        // length that the zero page gives.
        let mut longer_initramfs = initramfs.clone();
        longer_initramfs.push(0);
        // Another OEM revision with the same checksum.
        let mut other_table = table.clone();
        other_table[24] = other_table[24].wrapping_add(1);
        other_table[25] = other_table[25].wrapping_sub(1);
        let others = [
            build_with(&other_kernel, &initramfs, "console=ttyS0", &table),
            build_with(&kernel, &other_initramfs, "console=ttyS0", &table),
            build_with(&kernel, &longer_initramfs, "console=ttyS0", &table),
            build_with(&kernel, &initramfs, "console=ttyS1", &table),
            build_with(&kernel, &initramfs, "console=ttyS0 ", &table),
            build_with(&kernel, &initramfs, "console=ttyS0", &other_table),
        ];
        let mut measurements = BTreeSet::from([image.measurement]);
        for other in others {
            assert!(measurements.insert(other.measurement));
        }
    }

    #[test]
    fn measures_each_page_of_the_accepted_units_once() {
        let image = image();
        let file = IgvmFile::new_from_binary(&image.file, None).unwrap();
        let mut measured = BTreeSet::new();
        let mut vcpus = Vec::new();
        for directive in file.directives() {
            match directive {
                IgvmDirectiveHeader::PageData { gpa, .. } => assert!(measured.insert(*gpa)),
                IgvmDirectiveHeader::SnpVpContext { vp_index, .. } => vcpus.push(*vp_index),
                _ => unreachable!(),
            }
        }
        // The first unit without the legacy range, the 13 units of the kernel's memory, the 16
        // units of the initramfs and the unit after it, with no gap.
        let expected: BTreeSet<u64> = (0..UNIT)
            .chain(0x100_0000..0x4c0_0000)
            .step_by(PAGE as usize)
            .filter(|gpa| !LEGACY.contains(gpa))
            .collect();
        assert_eq!(measured, expected);
        assert_eq!(vcpus, vec![0, 1, 2, 3]);
    }

    #[test]
    fn refuses_parts_that_overlap_or_lie_outside_the_measured_units() {
        let mut pages = Pages::default();
        pages.bytes(0x1000, &[1; 0x2000]).unwrap();
        let error = pages.bytes(0x2000, &[2]).unwrap_err();
        assert!(error.contains("page 0x2000"), "{error}");

        let image = bzimage(0x1000);
        let plan = layout::plan(&kernel::parse(&image).unwrap(), 1).unwrap();
        for gpa in [LEGACY.start, UNIT, 0x4c0_0000, plan.accepted[1].end] {
            let mut pages = Pages::default();
            pages.bytes(gpa, &[1]).unwrap();
            let error = check_accepted(&plan, &pages).unwrap_err();
            assert!(error.contains(&format!("{gpa:#x}")), "{error}");
        }
    }
}
