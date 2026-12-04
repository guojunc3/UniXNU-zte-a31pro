// SPDX-License-Identifier: BSD-2-Clause-Patent
// A31 Pro / SM8350 passive snapshot. No controller, clock, PHY or SMMU writes.
// Inputs: runtime FDT ufshc@1d84000, clock-controller@100000;
// Linux v6.12 gcc-sm8350.c: ufs_phy_gdsc=0x77004,
// gcc_ufs_phy_axi_clk=0x77010, gcc_ufs_phy_ahb_clk=0x77018,
// gcc_ufs_phy_unipro_core_clk=0x7705c, gcc_aggre_ufs_phy_axi_clk=0x770cc.
#include <IOKit/IOMemoryDescriptor.h>
#include <libkern/libkern.h>
#include "A31UfsSurvey.h"


static uint32_t a31_ufs_read32(uintptr_t base, unsigned offset)
{
  return *reinterpret_cast<volatile const uint32_t *>(base + offset);
}

static uintptr_t a31_ufs_map(uint64_t address, uint64_t bytes, OSSharedPtr<IOMemoryMap> &keep)
{
  IODeviceMemory *memory = IODeviceMemory::withRange(address, bytes);
  if (!memory) return 0;
  keep = OSSharedPtr<IOMemoryMap>(memory->map(kIOMapAnywhere | kIOMapInhibitCache), OSNoRetain);
  memory->release();
  return keep ? static_cast<uintptr_t>(keep->getVirtualAddress()) : 0;
}

#include "A31UfsOccupancySnapshot.h"
#include "A31UfsDmaSnapshot.h"

static void a31_ufs_extended_snapshot(uintptr_t hc)
{
  uint32_t db0 = a31_ufs_read32(hc, 0x58), task0 = a31_ufs_read32(hc, 0x78);
  uint32_t rsr0 = a31_ufs_read32(hc, 0x60), trsr0 = a31_ufs_read32(hc, 0x80);
  uint32_t taskLow = a31_ufs_read32(hc, 0x70), taskHigh = a31_ufs_read32(hc, 0x74);
  uint32_t ahit = a31_ufs_read32(hc, 0x18);
  OSSharedPtr<IOMemoryMap> smmuMap;
  uintptr_t smmu = a31_ufs_map(0x15000000, 0x1000, smmuMap);
  if (!smmu) panic("A31 UFS SURVEY: SMMU map failed");
  A31SmmuSurvey r = a31_smmu_survey([smmu](unsigned off) { return a31_ufs_read32(smmu, off); });
  uint32_t db1 = a31_ufs_read32(hc, 0x58), task1 = a31_ufs_read32(hc, 0x78);
  uint32_t rsr1 = a31_ufs_read32(hc, 0x60), trsr1 = a31_ufs_read32(hc, 0x80);
  panic("A31 UFS SURVEY - INTENTIONAL STOP\n"
        "db=%x/%x task=%x/%x rsr=%x/%x tmrsr=%x/%x\n"
        "taskbase=%08x:%08x ahit=%x\n"
        "scr0=%x idr0=%x idr1=%x idr2=%x gfsr=%x\n"
        "status=%u groups=%u sid=e0 matches=%u shown=%u\n"
        "i=%x smr=%08x s2cr=%08x\n"
        "i=%x smr=%08x s2cr=%08x\n"
        "i=%x smr=%08x s2cr=%08x\n"
        "i=%x smr=%08x s2cr=%08x\n"
        "No writes, commands or context-bank access",
        db0, db1, task0, task1, rsr0, rsr1, trsr0, trsr1,
        taskHigh, taskLow, ahit, r.scr0, r.idr0, r.idr1, r.idr2, r.gfsr,
        r.status, r.groups, r.matches, r.stored,
        r.index[0], r.smr[0], r.s2cr[0], r.index[1], r.smr[1], r.s2cr[1],
        r.index[2], r.smr[2], r.s2cr[2], r.index[3], r.smr[3], r.s2cr[3]);
}

static void a31_ufs_snapshot(void)
{
  unsigned requested = 0;
  if (!PE_parse_boot_argn("a31-ufs-snapshot", &requested, sizeof(requested)) || (requested != 1 && requested != 2 && requested != 3)) return;
  // Only the one evidenced GCC page is mapped; no SM8550 power-domain window.
  OSSharedPtr<IOMemoryMap> gccMap, hostMap;
  uintptr_t gcc = a31_ufs_map(0x00177000, 0x1000, gccMap);
  if (!gcc) panic("A31 UFS PASSIVE: GCC map failed");
  uint32_t gdsc = a31_ufs_read32(gcc, 0x04);
  uint32_t axi = a31_ufs_read32(gcc, 0x10);
  uint32_t ahb = a31_ufs_read32(gcc, 0x18);
  uint32_t unipro = a31_ufs_read32(gcc, 0x5c);
  uint32_t aggre = a31_ufs_read32(gcc, 0xcc);
  // Conservative gate from the official passive probe. AHB with HWCG bit1
  // can report CLK_OFF while idle. AXI must be enabled and not report off.
  bool powered = (gdsc & 0x80000000U) != 0;
  bool ahbReady = (ahb & 1U) && (!(ahb & 0x80000000U) || (ahb & 2U));
  bool buses = (axi & 1U) && !(axi & 0x80000000U) && ahbReady;
  if (!powered || !buses) {
    panic("A31 UFS PASSIVE - HC SKIPPED\n"
          "gdsc=%08x axi=%08x ahb=%08x\n"
          "unipro=%08x aggre=%08x\n"
          "No register writes or storage commands", gdsc, axi, ahb, unipro, aggre);
  }
  uintptr_t hc = a31_ufs_map(0x01d84000, 0x3000, hostMap);
  if (!hc) panic("A31 UFS PASSIVE: host map failed");
  a31_ufs_dma_probe(hc);
  if (requested == 3) a31_ufs_occupancy_snapshot(hc);
  if (requested == 2) a31_ufs_extended_snapshot(hc);
  uint32_t cap = a31_ufs_read32(hc, 0x00);
  uint32_t ver = a31_ufs_read32(hc, 0x08);
  uint32_t is = a31_ufs_read32(hc, 0x20);
  uint32_t ie = a31_ufs_read32(hc, 0x24);
  uint32_t hcs = a31_ufs_read32(hc, 0x30);
  uint32_t hce = a31_ufs_read32(hc, 0x34);
  uint32_t low = a31_ufs_read32(hc, 0x50);
  uint32_t high = a31_ufs_read32(hc, 0x54);
  uint32_t db = a31_ufs_read32(hc, 0x58);
  uint32_t rsr = a31_ufs_read32(hc, 0x60);
  panic("A31 UFS PASSIVE - INTENTIONAL STOP\n"
        "gdsc=%08x axi=%08x ahb=%08x\n"
        "unipro=%08x aggre=%08x\n"
        "cap=%08x ver=%08x hcs=%08x hce=%08x\n"
        "is=%08x ie=%08x\n"
        "utrl=%08x:%08x db=%08x rsr=%08x\n"
        "No register writes or storage commands",
        gdsc, axi, ahb, unipro, aggre, cap, ver, hcs, hce,
        is, ie, high, low, db, rsr);
}
