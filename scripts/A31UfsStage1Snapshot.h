// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "A31UfsStage1.h"
#if defined(A31_UFS_SCSI)
#include "A31UfsScsiSnapshot.h"
static void a31_ufs_stage1_probe(uintptr_t hc){a31_ufs_scsi_probe(hc);}
#elif defined(A31_UFS_NOP)
#include "A31UfsNopSnapshot.h"
static void a31_ufs_stage1_probe(uintptr_t hc){a31_ufs_nop_probe(hc);}
#else
// CB-only translation/restore probe: no stream-map or list-base/doorbell writes.
static void a31_ufs_stage1_probe(uintptr_t hc)
{
  OSSharedPtr<IOMemoryMap> gr0Map,gr1Map,cbMap;
  uintptr_t gr0=a31_ufs_map(0x15000000,0x1000,gr0Map);
  if(!gr0)panic("A31 S1: GR0 map failed");
  auto sr=[gr0](unsigned o){return a31_ufs_read32(gr0,o);};
  A31SmmuOccupancy before=a31_smmu_occupancy(sr);
  if(before.status || before.idr2!=0x5111 || before.gfsr)panic("A31 S1: occupancy refused status=%u",before.status);
  uintptr_t gr1=a31_ufs_map(0x15001000,0x1000,gr1Map);
  uintptr_t cb=a31_ufs_map(0x15000000ULL+before.candidateOffset,0x1000,cbMap);
  if(!gr1 || !cb || (a31_ufs_read32(cb,0)&1) || a31_ufs_read32(cb,0x58))panic("A31 S1: candidate refused");
  constexpr unsigned bytes=65536, tableBytes=12288;
  IOOptionBits options=static_cast<IOOptionBits>(kIODirectionInOut)|static_cast<IOOptionBits>(kIOMemoryPhysicallyContiguous)|static_cast<IOOptionBits>(kIOMemoryMapperNone);
  IOBufferMemoryDescriptor *dma=IOBufferMemoryDescriptor::inTaskWithOptions(kernel_task,options,bytes,4096);
  IOBufferMemoryDescriptor *tables=IOBufferMemoryDescriptor::inTaskWithOptions(kernel_task,options,tableBytes,4096);
  if(!dma || !tables)panic("A31 S1: owned allocation failed");
  IOByteCount dc=0,tc=0;
  uint64_t pa=dma->getPhysicalSegment(0,&dc,kIOMemoryMapperNone),tp=tables->getPhysicalSegment(0,&tc,kIOMemoryMapperNone);
  void *va=dma->getBytesNoCopy();auto *tv=static_cast<uint64_t*>(tables->getBytesNoCopy());
  if(!va || !a31_dma_range(pa,bytes,dc,true) || !a31_dma_range(tp,tableBytes,tc,true) || !a31_s1_tables(tv,tp,pa))panic("A31 S1: owned ranges refused");
  bzero(va,bytes);
  // Minimum architecture line size from CTR_EL0, not a guessed 64-byte stride.
  uint64_t ctr;__asm__ volatile("mrs %0, ctr_el0":"=r"(ctr));
  unsigned line=4U<<((ctr>>16)&15);
  if(line<16 || line>4096)panic("A31 S1: cache geometry refused");
  for(unsigned off=0;off<tableBytes;off+=line){auto p=reinterpret_cast<uintptr_t>(tv)+off;__asm__ volatile("dc cvac, %0"::"r"(p):"memory");}
  __asm__ volatile("dsb sy":::"memory");
  // Compare the entire route table, not just aggregate counts.
  uint32_t route[510];for(unsigned i=0;i<before.groups;++i){route[2*i]=sr(0x800+4*i);route[2*i+1]=sr(0xc00+4*i);}
  auto stable=[&](){
    A31SmmuOccupancy f=a31_smmu_occupancy(sr);
    if(f.status || f.gfsr || f.candidate!=before.candidate || f.idr0!=before.idr0 || f.idr1!=before.idr1 || f.idr2!=before.idr2 || f.scr0!=before.scr0)return false;
    for(unsigned i=0;i<before.groups;++i)if(sr(0x800+4*i)!=route[2*i] || sr(0xc00+4*i)!=route[2*i+1])return false;
    return true;
  };
  auto read=[hc](unsigned off){return a31_ufs_read32(hc,off);};
  auto write=[hc](unsigned off,uint32_t v){if(off!=0x60||v>1)panic("A31 S1: queue write refused");*reinterpret_cast<volatile uint32_t*>(hc+off)=v;__asm__ volatile("dsb sy":::"memory");};
  auto cr=[&](unsigned region,unsigned off){return a31_ufs_read32(region?gr1:cb,off);};
  auto cw=[&](unsigned region,unsigned off,uint32_t v){*reinterpret_cast<volatile uint32_t*>((region?gr1:cb)+off)=v;__asm__ volatile("dsb sy":::"memory");};
  auto cq=[&](unsigned off){return *reinterpret_cast<volatile uint64_t*>(cb+off);};
  auto wq=[&](unsigned off,uint64_t v){*reinterpret_cast<volatile uint64_t*>(cb+off)=v;__asm__ volatile("dsb sy":::"memory");};
  A31S1Result s1;
  kprintf("A31S1: pa=%llx tables=%llx cb=%u before queue stop\\n",pa,tp,before.candidate);
  A31QueueResult q=a31_queue_transaction(read,write,[](){IODelay(100);},[&](){
    if(!stable())return 2U;
    s1=a31_s1_roundtrip(before.candidate,tp,pa,cr,cw,cq,wq,[](){IODelay(1);},false,true);
    if(!stable() || (s1.changed&&!s1.restored))return 2U;
    return s1.status?1U:0U;
  });
  // Keep both descriptors alive even if readback/sync failed. No DMA submitted.
  panic("A31 UFS STAGE1 HOLD - INTENTIONAL STOP\\npa=%llx tables=%llx cb=%u\\n"
    "retained=%u quiesced=%u queue deliberately isolated; not firmware restoration\\n"
    "s1 status=%u changed=%u restored=%u pages=%u guards=%u par0=%llx\\n"
    "queue status=%u restored=%u original=%u final=%u\\n"
    "primary=%u cleanup=%u cfg r%u off=%x want=%llx got=%llx\\n"
    "restore r%u off=%x want=%llx got=%llx\\nNo stream-route/list/doorbell writes; no storage commands",
    pa,tp,before.candidate,s1.retained,s1.quiesced,s1.status,s1.changed,s1.restored,s1.tested,s1.guards,s1.firstPar,q.status,q.restored,q.originalRsr,q.finalRsr,
    s1.primaryStatus,s1.restoreStep,s1.configRegion,s1.configOffset,s1.configExpected,s1.configObserved,
    s1.restoreRegion,s1.restoreOffset,s1.restoreExpected,s1.restoreObserved);
}
#endif
