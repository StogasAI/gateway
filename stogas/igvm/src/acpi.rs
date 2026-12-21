//! The ACPI tables that Linux reads in place of firmware's, in one measured page. They follow
//! ACPI 6.0, the oldest version that defines every field they use. The MADT lists the vCPUs and
//! nothing through which the host could choose where a vCPU starts, such as a multiprocessor
//! wakeup structure. The DSDT comes compiled from `dsdt.asl`.

use crate::layout::{ACPI, PAGE, VCPUS};

const RSDP: usize = 0x000;
const XSDT: usize = 0x040;
const FACS: usize = 0x0c0;
const FADT: usize = 0x100;
const MADT: usize = 0x240;
const DSDT: usize = 0x300;

const HEADER_SIZE: usize = 36;
const RSDP_SIZE: usize = 36;
const XSDT_SIZE: usize = HEADER_SIZE + 2 * 8;
const FACS_SIZE: usize = 64;
const FADT_SIZE: usize = 276;
const MADT_SIZE: usize = HEADER_SIZE + 8 + VCPUS as usize * 8 + 12 + 2 * 10;

/// The power management registers of QEMU's ICH9 chipset, at the I/O base that the DSDT gives
/// them. The power button sets a bit in the event block and raises the SCI, and a write of
/// sleep type 0 to the control block powers the guest off. The FADT leaves out the chipset's
/// timer: Secure TSC gives the time, and Linux would read a timer that the host emulates.
const PM_BASE: u32 = 0x600;
const PM1A_EVT_BLK: u32 = PM_BASE;
const PM1A_CNT_BLK: u32 = PM_BASE + 0x04;
const SCI_IRQ: u8 = 9;

const FADT_WBINVD: u32 = 1 << 0;
const FADT_PROC_C1: u32 = 1 << 2;
/// The guest has no sleep button. A clear `PWR_BUTTON` bit next to it declares the fixed power
/// button.
const FADT_SLP_BUTTON: u32 = 1 << 5;
const MADT_PCAT_COMPAT: u32 = 1;
const LOCAL_APIC: u32 = 0xfee0_0000;
const IO_APIC: u32 = 0xfec0_0000;

/// The table page, with the DSDT after the tables that this module writes.
pub fn page(dsdt: &[u8]) -> Result<Vec<u8>, String> {
    check_dsdt(dsdt)?;
    let mut page = vec![0u8; PAGE as usize];
    page[DSDT..DSDT + dsdt.len()].copy_from_slice(dsdt);
    let address = |offset: usize| ACPI + offset as u64;

    page[FACS..FACS + 4].copy_from_slice(b"FACS");
    page[FACS + 4..FACS + 8].copy_from_slice(&(FACS_SIZE as u32).to_le_bytes());
    page[FACS + 32] = 2;

    let mut fadt = header(b"FACP", FADT_SIZE, 6);
    let mut put = |at: usize, bytes: &[u8]| fadt[at..at + bytes.len()].copy_from_slice(bytes);
    put(36, &(address(FACS) as u32).to_le_bytes());
    put(40, &(address(DSDT) as u32).to_le_bytes());
    put(46, &u16::from(SCI_IRQ).to_le_bytes());
    put(56, &PM1A_EVT_BLK.to_le_bytes());
    put(64, &PM1A_CNT_BLK.to_le_bytes());
    // PM1_EVT_LEN and PM1_CNT_LEN.
    put(88, &[4, 2]);
    // Latencies above 100 and 1000 microseconds: no C2 or C3 state.
    put(96, &0x0fffu16.to_le_bytes());
    put(98, &0x0fffu16.to_le_bytes());
    // The CMOS register of the century.
    put(108, &[0x32]);
    put(
        112,
        &(FADT_WBINVD | FADT_PROC_C1 | FADT_SLP_BUTTON).to_le_bytes(),
    );
    put(140, &address(DSDT).to_le_bytes());
    checksum(&mut fadt, 9);
    page[FADT..FADT + FADT_SIZE].copy_from_slice(&fadt);

    let mut madt = header(b"APIC", MADT_SIZE, 4);
    madt.truncate(HEADER_SIZE);
    madt.extend(LOCAL_APIC.to_le_bytes());
    madt.extend(MADT_PCAT_COMPAT.to_le_bytes());
    for id in 0..VCPUS as u8 {
        // Processor Local APIC: ACPI processor UID and APIC ID, enabled.
        madt.extend([0, 8, id, id]);
        madt.extend(1u32.to_le_bytes());
    }
    // I/O APIC 0, with global system interrupts from 0.
    madt.extend([1, 12, 0, 0]);
    madt.extend(IO_APIC.to_le_bytes());
    madt.extend(0u32.to_le_bytes());
    // The timer's IRQ 0 is global system interrupt 2, and the SCI is level triggered and active
    // high, as on QEMU's q35 machine.
    for (irq, interrupt, flags) in [(0u8, 2u32, 0u16), (SCI_IRQ, u32::from(SCI_IRQ), 0x000d)] {
        madt.extend([2, 10, 0, irq]);
        madt.extend(interrupt.to_le_bytes());
        madt.extend(flags.to_le_bytes());
    }
    assert_eq!(madt.len(), MADT_SIZE);
    checksum(&mut madt, 9);
    page[MADT..MADT + MADT_SIZE].copy_from_slice(&madt);

    let mut xsdt = header(b"XSDT", XSDT_SIZE, 1);
    xsdt[HEADER_SIZE..HEADER_SIZE + 8].copy_from_slice(&address(FADT).to_le_bytes());
    xsdt[HEADER_SIZE + 8..].copy_from_slice(&address(MADT).to_le_bytes());
    checksum(&mut xsdt, 9);
    page[XSDT..XSDT + XSDT_SIZE].copy_from_slice(&xsdt);

    let rsdp = &mut page[RSDP..RSDP + RSDP_SIZE];
    rsdp[0..8].copy_from_slice(b"RSD PTR ");
    rsdp[9..15].copy_from_slice(b"STOGAS");
    rsdp[15] = 2;
    rsdp[20..24].copy_from_slice(&(RSDP_SIZE as u32).to_le_bytes());
    rsdp[24..32].copy_from_slice(&address(XSDT).to_le_bytes());
    checksum(&mut rsdp[..20], 8);
    checksum(rsdp, 32);
    Ok(page)
}

fn check_dsdt(dsdt: &[u8]) -> Result<(), String> {
    if dsdt.len() < HEADER_SIZE || &dsdt[0..4] != b"DSDT" {
        return Err("the DSDT is not an ACPI table".into());
    }
    if u32::from_le_bytes(dsdt[4..8].try_into().unwrap()) as usize != dsdt.len() {
        return Err("the DSDT's length is not its size".into());
    }
    if sum(dsdt) != 0 {
        return Err("the DSDT's checksum is wrong".into());
    }
    if DSDT + dsdt.len() > PAGE as usize {
        return Err(format!(
            "the DSDT is longer than {} bytes",
            PAGE as usize - DSDT
        ));
    }
    Ok(())
}

/// A table header with the table's signature, length and revision.
fn header(signature: &[u8; 4], length: usize, revision: u8) -> Vec<u8> {
    let mut table = vec![0u8; length];
    table[0..4].copy_from_slice(signature);
    table[4..8].copy_from_slice(&(length as u32).to_le_bytes());
    table[8] = revision;
    table[10..16].copy_from_slice(b"STOGAS");
    table[16..24].copy_from_slice(b"GATEWAY ");
    table[24..28].copy_from_slice(&1u32.to_le_bytes());
    table[28..32].copy_from_slice(b"STGS");
    table[32..36].copy_from_slice(&1u32.to_le_bytes());
    table
}

fn sum(bytes: &[u8]) -> u8 {
    bytes.iter().fold(0u8, |sum, byte| sum.wrapping_add(*byte))
}

/// Sets the byte at `at` so that the bytes sum to zero.
fn checksum(table: &mut [u8], at: usize) {
    table[at] = 0;
    table[at] = 0u8.wrapping_sub(sum(table));
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// A DSDT with a header and no definitions.
    pub fn dsdt() -> Vec<u8> {
        let mut table = header(b"DSDT", HEADER_SIZE, 2);
        checksum(&mut table, 9);
        table
    }

    fn u32_at(bytes: &[u8], at: usize) -> u32 {
        u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
    }
    fn u64_at(bytes: &[u8], at: usize) -> u64 {
        u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
    }
    /// The table at an address in the page, after checking its length and checksum.
    fn table<'a>(page: &'a [u8], address: u64, signature: &[u8; 4]) -> &'a [u8] {
        let at = (address - ACPI) as usize;
        let length = u32_at(page, at + 4) as usize;
        let table = &page[at..at + length];
        assert_eq!(&table[0..4], signature);
        assert_eq!(sum(table), 0, "{}", String::from_utf8_lossy(signature));
        table
    }

    #[test]
    fn writes_the_tables_that_linux_reads() {
        let page = page(&dsdt()).unwrap();
        // Linux finds the RSDP at the address in the zero page, which is the page's start.
        let rsdp = &page[..RSDP_SIZE];
        assert_eq!(&rsdp[0..8], b"RSD PTR ");
        assert_eq!(sum(&rsdp[..20]), 0);
        assert_eq!(sum(rsdp), 0);
        assert_eq!(rsdp[15], 2);
        assert_eq!(u32_at(rsdp, 16), 0);

        let xsdt = table(&page, u64_at(rsdp, 24), b"XSDT");
        assert_eq!(xsdt.len(), HEADER_SIZE + 16);
        let fadt = table(&page, u64_at(xsdt, 36), b"FACP");
        let madt = table(&page, u64_at(xsdt, 44), b"APIC");

        assert_eq!((fadt.len(), fadt[8], fadt[131]), (276, 6, 0));
        let facs_at = (u32_at(fadt, 36) as u64 - ACPI) as usize;
        assert_eq!(facs_at % 64, 0);
        assert_eq!(&page[facs_at..facs_at + 4], b"FACS");
        assert_eq!(u32_at(&page, facs_at + 4), 64);
        assert_eq!(u64_at(fadt, 132), 0);
        assert_eq!(u32_at(fadt, 40) as u64, u64_at(fadt, 140));
        table(&page, u64_at(fadt, 140), b"DSDT");
        assert_eq!(u16::from_le_bytes([fadt[46], fadt[47]]), 9);
        assert_eq!(
            u32_at(fadt, 48),
            0,
            "no SMI command port: the guest starts in ACPI mode"
        );
        assert_eq!(
            [u32_at(fadt, 56), u32_at(fadt, 64), u32_at(fadt, 76)],
            [0x600, 0x604, 0]
        );
        // No PM2 block or PM timer.
        assert_eq!(&fadt[88..92], &[4, 2, 0, 0]);
        assert_eq!(u32_at(fadt, 112), 0b10_0101);

        // The MADT: the local APIC, then one enabled entry for each vCPU, the I/O APIC and two
        // interrupt source overrides, and nothing else.
        assert_eq!(madt[8], 4);
        assert_eq!((u32_at(madt, 36), u32_at(madt, 40)), (0xfee0_0000, 1));
        let mut entries = Vec::new();
        let mut at = 44;
        while at < madt.len() {
            let (kind, length) = (madt[at], madt[at + 1] as usize);
            entries.push((kind, madt[at + 2..at + length].to_vec()));
            at += length;
        }
        assert_eq!(at, madt.len());
        assert_eq!(
            entries,
            vec![
                (0, vec![0, 0, 1, 0, 0, 0]),
                (0, vec![1, 1, 1, 0, 0, 0]),
                (0, vec![2, 2, 1, 0, 0, 0]),
                (0, vec![3, 3, 1, 0, 0, 0]),
                (1, vec![0, 0, 0x00, 0x00, 0xc0, 0xfe, 0, 0, 0, 0]),
                (2, vec![0, 0, 2, 0, 0, 0, 0, 0]),
                (2, vec![0, 9, 9, 0, 0, 0, 0x0d, 0]),
            ]
        );
    }

    #[test]
    fn refuses_a_dsdt_that_linux_would_misread() {
        let refused = |change: &dyn Fn(&mut Vec<u8>), reason: &str| {
            let mut table = dsdt();
            change(&mut table);
            let Err(error) = page(&table) else {
                panic!("{reason}")
            };
            assert!(error.contains(reason), "{error}");
        };
        refused(&|table| table[0] = b'S', "not an ACPI table");
        refused(&|table| table.truncate(20), "not an ACPI table");
        refused(&|table| table.push(0), "length");
        refused(&|table| table[20] ^= 1, "checksum");
        refused(
            &|table| {
                table.resize(PAGE as usize - DSDT + 1, 0);
                let length = table.len() as u32;
                table[4..8].copy_from_slice(&length.to_le_bytes());
                checksum(table, 9);
            },
            "longer than 3328 bytes",
        );
        let mut longest = dsdt();
        longest.resize(PAGE as usize - DSDT, 0);
        let length = longest.len() as u32;
        longest[4..8].copy_from_slice(&length.to_le_bytes());
        checksum(&mut longest, 9);
        assert!(page(&longest).is_ok());
    }
}
