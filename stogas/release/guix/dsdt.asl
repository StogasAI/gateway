/*
 * The DSDT of the gateway guest, which the image builder places in the measured ACPI page. It
 * describes only what Linux uses on QEMU's q35 machine: the PCI root bridge with the windows in
 * which Linux places device registers, the fw_cfg device that holds the deployment settings, and
 * the S5 sleep type, through which Linux powers the guest off. PCI devices use MSI-X, so there is
 * no interrupt routing. With no firmware, _INI turns on the chipset's power management
 * registers.
 */
DefinitionBlock ("", "DSDT", 2, "STOGAS", "GATEWAY", 1)
{
    Scope (\_SB)
    {
        Device (PCI0)
        {
            Name (_HID, EisaId ("PNP0A03"))
            Name (_UID, Zero)
            Name (_CRS, ResourceTemplate ()
            {
                WordBusNumber (ResourceProducer, MinFixed, MaxFixed, PosDecode,
                    0x0000, 0x0000, 0x00FF, 0x0000, 0x0100)
                IO (Decode16, 0x0CF8, 0x0CF8, 0x01, 0x08)
                WordIO (ResourceProducer, MinFixed, MaxFixed, PosDecode, EntireRange,
                    0x0000, 0x0000, 0x0CF7, 0x0000, 0x0CF8)
                WordIO (ResourceProducer, MinFixed, MaxFixed, PosDecode, EntireRange,
                    0x0000, 0x0D00, 0xFFFF, 0x0000, 0xF300)
                // From the end of the 2 GiB of low memory to 0xE0000000, below the chipset.
                DWordMemory (ResourceProducer, PosDecode, MinFixed, MaxFixed,
                    NonCacheable, ReadWrite,
                    0x00000000, 0x80000000, 0xDFFFFFFF, 0x00000000, 0x60000000)
                // From the end of the 16 GiB of memory, at 18 GiB, to the top of a 48-bit
                // address space. Linux limits this window to the guest's physical address width.
                QWordMemory (ResourceProducer, PosDecode, MinFixed, MaxFixed,
                    Cacheable, ReadWrite,
                    0x0000000000000000, 0x0000000480000000, 0x0000FFFFFFFFFFFF,
                    0x0000000000000000, 0x0000FFFB80000000)
            })

            Device (FWCF)
            {
                Name (_HID, "QEMU0002")
                Name (_CRS, ResourceTemplate ()
                {
                    IO (Decode16, 0x0510, 0x0510, 0x01, 0x0C)
                })
            }

            // The ICH9 LPC bridge: PMBASE places the power management registers at I/O port
            // 0x600, where the FADT gives them, and ACPI_CNTL turns them on.
            Device (LPC)
            {
                Name (_ADR, 0x001F0000)
                OperationRegion (PMRG, PCI_Config, 0x40, 0x05)
                Field (PMRG, AnyAcc, NoLock, Preserve)
                {
                    PMBS, 32,
                    ACTL, 8
                }

                Method (_INI, 0, Serialized)
                {
                    PMBS = 0x0600
                    ACTL = 0x80
                }
            }
        }
    }

    Name (_S5, Package (0x04) { Zero, Zero, Zero, Zero })
}
