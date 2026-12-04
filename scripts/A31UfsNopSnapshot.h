// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include "A31UfsNopTransport.h"
#include "A31UfsStage1.h"
static void a31_ufs_nop_probe(uintptr_t hc)
{
  OSSharedPtr<IOMemoryMap> gr0Map,gr1Map,cbMap;
  uintptr_t gr0=a31_ufs_map(0x15000000,0x1000,gr0Map);
  if(!gr0)panic("A31 NOP: GR0 map failed");
  auto sr=[gr0](unsigned o){return a31_ufs_read32(gr0,o);};
  A31SmmuOccupancy before=a31_smmu_occupancy(sr);
  if(before.status||before.idr2!=0x5111||before.gfsr)panic("A31 NOP: occupancy refused status=%u",before.status);
  uintptr_t gr1=a31_ufs_map(0x15001000,0x1000,gr1Map);
  uintptr_t cb=a31_ufs_map(0x15000000ULL+before.candidateOffset,0x1000,cbMap);
  if(!gr1||!cb||(a31_ufs_read32(cb,0)&1)||a31_ufs_read32(cb,0x58))panic("A31 NOP: candidate refused");
  IOOptionBits options=static_cast<IOOptionBits>(kIODirectionInOut)|static_cast<IOOptionBits>(kIOMemoryPhysicallyContiguous)|static_cast<IOOptionBits>(kIOMemoryMapperNone);
  auto *dma=IOBufferMemoryDescriptor::inTaskWithOptions(kernel_task,options,65536,4096);
  auto *tables=IOBufferMemoryDescriptor::inTaskWithOptions(kernel_task,options,12288,4096);
  if(!dma||!tables)panic("A31 NOP: owned allocation failed");
  IOByteCount dc=0,tc=0;
  uint64_t pa=dma->getPhysicalSegment(0,&dc,kIOMemoryMapperNone),tp=tables->getPhysicalSegment(0,&tc,kIOMemoryMapperNone);
  auto *va=static_cast<uint8_t*>(dma->getBytesNoCopy());
  auto *tv=static_cast<uint64_t*>(tables->getBytesNoCopy());
  if(!va||!a31_dma_range(pa,65536,dc,true)||!a31_dma_range(tp,12288,tc,true)||!a31_s1_tables(tv,tp,pa))panic("A31 NOP: ranges refused");
  bzero(va,65536);
  uint64_t ctr;__asm__ volatile("mrs %0, ctr_el0":"=r"(ctr));
  unsigned line=4U<<((ctr>>16)&15);
  if(line<16||line>4096)panic("A31 NOP: cache geometry refused");
  for(unsigned off=0;off<12288;off+=line){auto p=reinterpret_cast<uintptr_t>(tv)+off;__asm__ volatile("dc cvac, %0"::"r"(p):"memory");}
  __asm__ volatile("dsb sy":::"memory");
  auto cr=[&](unsigned region,unsigned off){return a31_ufs_read32(region?gr1:cb,off);};
  auto cw=[&](unsigned region,unsigned off,uint32_t v){*reinterpret_cast<volatile uint32_t*>((region?gr1:cb)+off)=v;__asm__ volatile("dsb sy":::"memory");};
  auto cq=[&](unsigned off){return *reinterpret_cast<volatile uint64_t*>(cb+off);};
  auto wq=[&](unsigned off,uint64_t v){*reinterpret_cast<volatile uint64_t*>(cb+off)=v;__asm__ volatile("dsb sy":::"memory");};
  auto hr=[hc](unsigned off){return a31_ufs_read32(hc,off);};
  auto hw=[hc](unsigned off,uint32_t v){
    if(off!=0x50&&off!=0x54&&off!=0x60&&off!=0x58)panic("A31 NOP: HC write refused");
    *reinterpret_cast<volatile uint32_t*>(hc+off)=v;__asm__ volatile("dsb sy":::"memory");
  };
  auto sw=[gr0](unsigned off,uint32_t v){
    if(off<0x800||off>=0x1000||(off&3))panic("A31 NOP: route write refused");
    *reinterpret_cast<volatile uint32_t*>(gr0+off)=v;__asm__ volatile("dsb sy":::"memory");
  };
  auto cache=[&](bool invalidate){
    __asm__ volatile("dsb sy":::"memory");
    for(unsigned off=0;off<65536;off+=line){auto p=reinterpret_cast<uintptr_t>(va)+off;
      if(invalidate){__asm__ volatile("dc civac, %0"::"r"(p):"memory");}
      else {__asm__ volatile("dc cvac, %0"::"r"(p):"memory");}
    }
    __asm__ volatile("dsb sy":::"memory");
  };
  auto sync=[&](){cw(0,0x610,before.candidate);cw(0,0x7f0,0xffffffffU);
    for(unsigned i=0;i<1000;++i){if(!(cr(0,0x7f4)&1))return true;IODelay(1);}return false;};
  A31NopResult nop;A31S1Result s1;
  // The outer guard stops an idle firmware queue and never restores it after work.
  A31QueueResult q=a31_queue_transaction(hr,[&](unsigned o,uint32_t v){if(o!=0x60||v>1)panic("A31 NOP: guard write refused");hw(o,v);},[](){IODelay(100);},[&](){
    auto now=a31_smmu_occupancy(sr);
    if(now.status||now.gfsr||now.candidate!=before.candidate)return 2U;
    s1=a31_s1_session(before.candidate,tp,pa,cr,cw,cq,wq,[](){IODelay(1);},false,true,[&](){
      nop=a31_ufs_nop_transport(before.candidate,before.groups,va,hr,hw,sr,sw,cache,sync,[](){IODelay(100);});
      return nop.cleanup||!nop.detached?2U:(nop.status?1U:0U);
    });
    return 2U;
  });
  // Do not free or return to firmware. No disk writes, retries, or old DMA reuse.
  panic("A31 UFS NOP - INTENTIONAL STOP\npa=%llx tables=%llx cb=%u slot=%u\n"
    "nop=%u cleanup=%u submitted=%u completed=%u stopped=%u detached=%u polls=%u\n"
    "ocs=%x response=%u hcs=%x is=%x db=%x fsr=%x gfsr=%x\n"
    "s1=%u primary=%u cleanup=%u retained=%u quiesced=%u queue=%u rsr=%u\n"
    "cfg r%u off=%x want=%llx got=%llx\nMemory retained; no SCSI/storage writes; NOP only",
    pa,tp,before.candidate,nop.slot,nop.status,nop.cleanup,nop.submitted,nop.completed,nop.stopped,nop.detached,nop.polls,
    nop.ocs,nop.response,nop.hcs,nop.is,nop.db,cr(0,0x58),sr(0x48),
    s1.status,s1.primaryStatus,s1.restoreStep,s1.retained,s1.quiesced,q.status,hr(0x60),
    s1.configRegion,s1.configOffset,s1.configExpected,s1.configObserved);
}
