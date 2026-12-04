// SPDX-License-Identifier: BSD-2-Clause-Patent
// Included after a31_ufs_map/read32. No register writes or DMA commands.
#include "A31UfsOccupancy.h"
static void a31_ufs_occupancy_snapshot(uintptr_t hc)
{
  OSSharedPtr<IOMemoryMap> gr0Map, gr1Map, cbMap;
  uintptr_t gr0=a31_ufs_map(0x15000000,0x1000,gr0Map);
  if(!gr0) panic("A31 UFS OCCUPANCY: GR0 map failed");
  auto read=[gr0](unsigned off){return a31_ufs_read32(gr0,off);};
  A31SmmuOccupancy r=a31_smmu_occupancy(read);
  uint32_t db=a31_ufs_read32(hc,0x58), task=a31_ufs_read32(hc,0x78);
  kprintf("A31OCC: status=%u valid=%u free=%u groups=%u matches=%u cb=%u banks=%u s2banks=%u offset=%x db=%x task=%x\n",
    r.status,r.valid,r.freeGroups,r.groups,r.matches,r.candidate,r.banks,r.s2banks,r.candidateOffset,db,task);
  if(r.status || db || task) panic("A31 UFS OCCUPANCY: candidate inspection refused status=%u db=%x task=%x",r.status,db,task);
  // Stage-1 candidate chosen only after all valid stream references were checked.
  // Readability / unused table references do not confer ownership.
  uintptr_t gr1=a31_ufs_map(0x15001000,0x1000,gr1Map);
  if(!gr1) panic("A31 UFS OCCUPANCY: GR1 map failed");
  uint32_t cbar=a31_ufs_read32(gr1,4*r.candidate);
  uint32_t cba2r=a31_ufs_read32(gr1,0x800+4*r.candidate);
  kprintf("A31OCC: before CB read offset=%x cbar=%x cba2r=%x\n",r.candidateOffset,cbar,cba2r);
  uintptr_t cb=a31_ufs_map(0x15000000ULL+r.candidateOffset,0x1000,cbMap);
  if(!cb) panic("A31 UFS OCCUPANCY: CB map failed");
  uint32_t sctlr=a31_ufs_read32(cb,0),fsr=a31_ufs_read32(cb,0x58);
  // A second full scan checks that no table reference appeared while mapping.
  A31SmmuOccupancy after=a31_smmu_occupancy(read);
  db=a31_ufs_read32(hc,0x58);task=a31_ufs_read32(hc,0x78);
  panic("A31 UFS OCCUPANCY - INTENTIONAL STOP\n"
    "status=%u groups=%u valid=%u free=%u matches=%u\n"
    "scr0=%x idr0=%x idr1=%x idr2=%x gfsr=%x\n"
    "cb=%u banks=%u s2banks=%u pages=%u pagebytes=%u off=%x\n"
    "cbar=%x cba2r=%x sctlr=%x fsr=%x\n"
    "after status=%u cb=%u valid=%u free=%u matches=%u db=%x task=%x\n"
    "Read only; no ownership or DMA validation",
    r.status,r.groups,r.valid,r.freeGroups,r.matches,r.scr0,r.idr0,r.idr1,r.idr2,r.gfsr,
    r.candidate,r.banks,r.s2banks,r.pages,r.pageBytes,r.candidateOffset,cbar,cba2r,sctlr,fsr,
    after.status,after.candidate,after.valid,after.freeGroups,after.matches,db,task);
}
