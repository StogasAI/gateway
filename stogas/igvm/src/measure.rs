//! The SEV-SNP launch measurement of an IGVM file, as the processor computes it when the host
//! loads the file's pages and VMSAs in order (SEV-SNP firmware ABI, `PAGE_INFO`). It reads the
//! file that the image builder wrote and refuses anything that the processor would not measure
//! as this module does: an unmeasured or shared page, a page of another type, a page after the
//! first VMSA, or VMSAs out of order.

use crate::layout::{PAGE, VCPUS};
use igvm::{IgvmDirectiveHeader, IgvmFile, IgvmPlatformHeader};
use igvm_defs::{IgvmPageDataFlags, IgvmPageDataType, IgvmPlatformType};
use sha2::{Digest, Sha384};
use zerocopy::IntoBytes;

/// The address at which QEMU and KVM measure every VMSA.
pub const VMSA_GPA: u64 = 0xffff_ffff_f000;

const PAGE_INFO_SIZE: u16 = 0x70;
const PAGE_TYPE_NORMAL: u8 = 1;
const PAGE_TYPE_VMSA: u8 = 2;
const PAGE_TYPE_SECRETS: u8 = 5;
const PAGE_TYPE_CPUID: u8 = 6;

/// The digest after one more page: SHA-384 of the `PAGE_INFO` that holds the digest so far, the
/// page's contents digest, its type and its address, with no VMPL permissions.
fn extend(digest: &[u8; 48], contents: &[u8; 48], page_type: u8, gpa: u64) -> [u8; 48] {
    let mut info = [0u8; PAGE_INFO_SIZE as usize];
    info[0..48].copy_from_slice(digest);
    info[48..96].copy_from_slice(contents);
    info[96..98].copy_from_slice(&PAGE_INFO_SIZE.to_le_bytes());
    info[98] = page_type;
    info[104..112].copy_from_slice(&gpa.to_le_bytes());
    Sha384::digest(info).into()
}

pub fn measure(file: &IgvmFile) -> Result<[u8; 48], String> {
    match file.platforms() {
        [IgvmPlatformHeader::SupportedPlatform(platform)]
            if platform.platform_type == IgvmPlatformType::SEV_SNP
                && platform.compatibility_mask == 1 => {}
        _ => return Err("the image is not for SEV-SNP alone".into()),
    }
    if !file.initializations().is_empty() {
        return Err("the image has initialization headers".into());
    }
    let zero_page: [u8; 48] = Sha384::digest([0u8; PAGE as usize]).into();
    let mut digest = [0u8; 48];
    let mut last_page = None;
    let mut vcpus = 0u16;
    for directive in file.directives() {
        match directive {
            IgvmDirectiveHeader::PageData {
                gpa,
                compatibility_mask: 1,
                flags,
                data_type,
                data,
            } => {
                if vcpus > 0 {
                    return Err(format!("page {gpa:#x} comes after a VMSA"));
                }
                if last_page.is_some_and(|last| *gpa <= last) {
                    return Err(format!("page {gpa:#x} is out of order"));
                }
                last_page = Some(*gpa);
                if *flags != IgvmPageDataFlags::new() {
                    return Err(format!("page {gpa:#x} is not an ordinary measured page"));
                }
                digest = match (*data_type, data.len() as u64) {
                    (IgvmPageDataType::NORMAL, 0) => {
                        extend(&digest, &zero_page, PAGE_TYPE_NORMAL, *gpa)
                    }
                    (IgvmPageDataType::NORMAL, PAGE) => extend(
                        &digest,
                        &Sha384::digest(data).into(),
                        PAGE_TYPE_NORMAL,
                        *gpa,
                    ),
                    (IgvmPageDataType::SECRETS, 0) => {
                        extend(&digest, &[0; 48], PAGE_TYPE_SECRETS, *gpa)
                    }
                    (IgvmPageDataType::CPUID_DATA, 0) => {
                        extend(&digest, &[0; 48], PAGE_TYPE_CPUID, *gpa)
                    }
                    _ => {
                        return Err(format!(
                            "page {gpa:#x} has a type or size that the image does not use"
                        ));
                    }
                };
            }
            IgvmDirectiveHeader::SnpVpContext {
                gpa,
                compatibility_mask: 1,
                vp_index,
                vmsa,
            } => {
                if *gpa != VMSA_GPA || *vp_index != vcpus {
                    return Err(format!(
                        "the VMSA of vCPU {vp_index} is out of order or place"
                    ));
                }
                let mut page = vmsa.as_bytes().to_vec();
                page.resize(PAGE as usize, 0);
                digest = extend(
                    &digest,
                    &Sha384::digest(&page).into(),
                    PAGE_TYPE_VMSA,
                    VMSA_GPA,
                );
                vcpus += 1;
            }
            _ => return Err("the image has a directive that it does not use".into()),
        }
    }
    if vcpus != VCPUS {
        return Err(format!("the image has {vcpus} VMSAs, not {VCPUS}"));
    }
    Ok(digest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vmsa;
    use igvm::IgvmRevision;
    use igvm_defs::IGVM_VHS_SUPPORTED_PLATFORM;

    fn platform(platform_type: IgvmPlatformType) -> IgvmPlatformHeader {
        IgvmPlatformHeader::SupportedPlatform(IGVM_VHS_SUPPORTED_PLATFORM {
            compatibility_mask: 1,
            highest_vtl: 0,
            platform_type,
            platform_version: 1,
            shared_gpa_boundary: 0,
        })
    }
    fn page(gpa: u64, flags: IgvmPageDataFlags) -> IgvmDirectiveHeader {
        IgvmDirectiveHeader::PageData {
            gpa,
            compatibility_mask: 1,
            flags,
            data_type: IgvmPageDataType::NORMAL,
            data: vec![7; PAGE as usize],
        }
    }
    fn vcpu(vp_index: u16) -> IgvmDirectiveHeader {
        IgvmDirectiveHeader::SnpVpContext {
            gpa: VMSA_GPA,
            compatibility_mask: 1,
            vp_index,
            vmsa: Box::new(if vp_index == 0 {
                vmsa::first(0x100_0000)
            } else {
                vmsa::parked()
            }),
        }
    }
    fn measured(
        platform_type: IgvmPlatformType,
        directives: Vec<IgvmDirectiveHeader>,
    ) -> Result<[u8; 48], String> {
        let file = IgvmFile::new(
            IgvmRevision::V1,
            vec![platform(platform_type)],
            Vec::new(),
            directives,
        )
        .unwrap();
        let mut bytes = Vec::new();
        file.serialize(&mut bytes).unwrap();
        measure(&IgvmFile::new_from_binary(&bytes, None).unwrap())
    }
    fn image(pages: Vec<IgvmDirectiveHeader>, vcpus: &[u16]) -> Vec<IgvmDirectiveHeader> {
        pages
            .into_iter()
            .chain(vcpus.iter().map(|&index| vcpu(index)))
            .collect()
    }

    #[test]
    fn measures_pages_then_vmsas() {
        let plain = IgvmPageDataFlags::new();
        let one = measured(
            IgvmPlatformType::SEV_SNP,
            image(vec![page(0x1000, plain)], &[0, 1, 2, 3]),
        )
        .unwrap();
        let two = measured(
            IgvmPlatformType::SEV_SNP,
            image(
                vec![page(0x1000, plain), page(0x2000, plain)],
                &[0, 1, 2, 3],
            ),
        )
        .unwrap();
        assert_ne!(one, two);
        let moved = measured(
            IgvmPlatformType::SEV_SNP,
            image(vec![page(0x3000, plain)], &[0, 1, 2, 3]),
        )
        .unwrap();
        assert_ne!(one, moved);
    }

    #[test]
    fn refuses_what_the_processor_would_measure_otherwise() {
        let plain = IgvmPageDataFlags::new();
        let refused = |platform_type, directives, reason: &str| {
            let error = measured(platform_type, directives).unwrap_err();
            assert!(error.contains(reason), "{error}");
        };
        let snp = IgvmPlatformType::SEV_SNP;
        refused(
            IgvmPlatformType::SEV_ES,
            image(vec![page(0x1000, plain)], &[]),
            "SEV-SNP",
        );
        refused(
            snp,
            image(
                vec![page(0x1000, plain.with_unmeasured(true))],
                &[0, 1, 2, 3],
            ),
            "ordinary",
        );
        refused(
            snp,
            image(vec![page(0x1000, plain.with_shared(true))], &[0, 1, 2, 3]),
            "ordinary",
        );
        refused(
            snp,
            image(
                vec![page(0x2000, plain), page(0x1000, plain)],
                &[0, 1, 2, 3],
            ),
            "out of order",
        );
        refused(
            snp,
            image(
                vec![page(0x1000, plain), page(0x1000, plain)],
                &[0, 1, 2, 3],
            ),
            "out of order",
        );
        refused(
            snp,
            image(vec![page(0x1000, plain)], &[1, 0, 2, 3]),
            "vCPU 1",
        );
        refused(snp, image(vec![page(0x1000, plain)], &[0, 1, 2]), "3 VMSAs");
        let mut late = image(vec![page(0x1000, plain)], &[0, 1, 2, 3]);
        late.insert(2, page(0x2000, plain));
        refused(snp, late, "after a VMSA");
    }
}
