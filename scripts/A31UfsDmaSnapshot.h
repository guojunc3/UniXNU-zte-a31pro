// SPDX-License-Identifier: BSD-2-Clause-Patent
#include <IOKit/IOBufferMemoryDescriptor.h>
#include "A31UfsQueueGuard.h"
#include "A31UfsStage1Snapshot.h"
// Called only after the existing GCC/host accessibility gates. No disk commands.
static void a31_ufs_dma_probe(uintptr_t hc)
{
  unsigned enabled=0;
  if(!PE_parse_boot_argn("a31-ufs-dma",&enabled,sizeof(enabled))) return;
  if(enabled==2) {a31_ufs_stage1_probe(hc);return;}
  if(enabled!=1)return;
  OSSharedPtr<IOMemoryMap> gr0Map,cbMap;
  uintptr_t gr0=a31_ufs_map(0x15000000,0x1000,gr0Map);
  if(!gr0) panic("A31 DMA: SMMU map failed");
  auto sr=[gr0](unsigned off){return a31_ufs_read32(gr0,off);};
  A31SmmuOccupancy before=a31_smmu_occupancy(sr);
  if(before.status || before.idr2!=0x5111) panic("A31 DMA: geometry/state refused status=%u idr2=%x",before.status,before.idr2);
  uintptr_t cb=a31_ufs_map(0x15000000ULL+before.candidateOffset,0x1000,cbMap);
  if(!cb || (a31_ufs_read32(cb,0)&1)) panic("A31 DMA: candidate enabled or inaccessible");
  constexpr unsigned bytes=65536;
  IOBufferMemoryDescriptor *dma=IOBufferMemoryDescriptor::inTaskWithOptions(kernel_task,
    static_cast<IOOptionBits>(kIODirectionInOut)|static_cast<IOOptionBits>(kIOMemoryPhysicallyContiguous)|
    static_cast<IOOptionBits>(kIOMemoryMapperNone),bytes,4096);
  if(!dma) panic("A31 DMA: own buffer allocation failed");
  IOByteCount contiguous=0;
  uint64_t pa=dma->getPhysicalSegment(0,&contiguous,kIOMemoryMapperNone);
  void *va=dma->getBytesNoCopy();
  bool wide=(a31_ufs_read32(hc,0)&0x01000000U)!=0;
  if(!va || !a31_dma_range(pa,bytes,contiguous,wide)) {
    dma->release();panic("A31 DMA: range refused pa=%llx contiguous=%llu wide=%u",pa,(uint64_t)contiguous,wide);
  }
  bzero(va,bytes); // CPU-owned buffer only; not exposed to any device.
  A31SmmuOccupancy fresh=a31_smmu_occupancy(sr);
  if(fresh.status || fresh.candidate!=before.candidate || fresh.valid!=before.valid || (a31_ufs_read32(cb,0)&1))
    panic("A31 DMA: pre-stop SMMU state changed");
  kprintf("A31DMA: owned pa=%llx bytes=%u contiguous=%llu cb=%u; before queue roundtrip\\n",pa,bytes,(uint64_t)contiguous,fresh.candidate);
  auto read=[hc](unsigned off){return a31_ufs_read32(hc,off);};
  auto write=[hc](unsigned off,uint32_t value){
    if(off!=0x60 || value>1) panic("A31 DMA: illegal MMIO write");
    *reinterpret_cast<volatile uint32_t*>(hc+off)=value;
    __asm__ volatile("dsb sy" ::: "memory");
  };
  A31QueueResult result=a31_queue_roundtrip(read,write,[](){IODelay(100);});
  // Retain dma until intentional panic/reset. It was never programmed as DMA.
  panic("A31 UFS DMA QUEUE - INTENTIONAL STOP\\n"
    "pa=%llx bytes=%u contiguous=%llu wide=%u\\n"
    "status=%u original=%u final=%u stop=%u restored=%u polls=%u/%u\\n"
    "Only UTRLRSR stop/restore; no list/SMMU writes or storage commands",
    pa,bytes,(uint64_t)contiguous,wide,result.status,result.originalRsr,result.finalRsr,
    result.stopIssued,result.restored,result.stopPolls,result.restorePolls);
}
