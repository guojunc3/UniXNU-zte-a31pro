// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include "A31UfsScsiTransport.h"
#include "A31UfsStage1.h"
static void a31_ufs_scsi_probe(uintptr_t hc)
{
  OSSharedPtr<IOMemoryMap> gr0Map,gr1Map,cbMap;
  uintptr_t gr0=a31_ufs_map(0x15000000,0x1000,gr0Map);
  if(!gr0)panic("A31 SCSI: GR0 map failed");
  auto sr=[gr0](unsigned o){return a31_ufs_read32(gr0,o);};
  A31SmmuOccupancy before=a31_smmu_occupancy(sr);
  if(before.status||before.idr2!=0x5111||before.gfsr)panic("A31 SCSI: occupancy refused status=%u",before.status);
  uintptr_t gr1=a31_ufs_map(0x15001000,0x1000,gr1Map);
  uintptr_t cb=a31_ufs_map(0x15000000ULL+before.candidateOffset,0x1000,cbMap);
  if(!gr1||!cb||(a31_ufs_read32(cb,0)&1)||!a31_smmu_fsr_clean(a31_ufs_read32(cb,0x58)))panic("A31 SCSI: candidate refused");
  IOOptionBits options=static_cast<IOOptionBits>(kIODirectionInOut)|static_cast<IOOptionBits>(kIOMemoryPhysicallyContiguous)|static_cast<IOOptionBits>(kIOMemoryMapperNone);
  auto *dma=IOBufferMemoryDescriptor::inTaskWithOptions(kernel_task,options,65536,4096);
  auto *tables=IOBufferMemoryDescriptor::inTaskWithOptions(kernel_task,options,12288,4096);
  if(!dma||!tables)panic("A31 SCSI: owned allocation failed");
  IOByteCount dc=0,tc=0;
  uint64_t pa=dma->getPhysicalSegment(0,&dc,kIOMemoryMapperNone),tp=tables->getPhysicalSegment(0,&tc,kIOMemoryMapperNone);
  auto *va=static_cast<uint8_t*>(dma->getBytesNoCopy());
  auto *tv=static_cast<uint64_t*>(tables->getBytesNoCopy());
  if(!va||!a31_dma_range(pa,65536,dc,true)||!a31_dma_range(tp,12288,tc,true)||!a31_s1_tables(tv,tp,pa))panic("A31 SCSI: ranges refused");
  bzero(va,65536);
  uint64_t ctr;__asm__ volatile("mrs %0, ctr_el0":"=r"(ctr));
  unsigned line=4U<<((ctr>>16)&15);
  if(line<16||line>4096)panic("A31 SCSI: cache geometry refused");
  for(unsigned off=0;off<12288;off+=line){auto p=reinterpret_cast<uintptr_t>(tv)+off;__asm__ volatile("dc cvac, %0"::"r"(p):"memory");}
  __asm__ volatile("dsb sy":::"memory");
  auto cr=[&](unsigned region,unsigned off){return a31_ufs_read32(region?gr1:cb,off);};
  auto cw=[&](unsigned region,unsigned off,uint32_t v){*reinterpret_cast<volatile uint32_t*>((region?gr1:cb)+off)=v;__asm__ volatile("dsb sy":::"memory");};
  auto cq=[&](unsigned off){return *reinterpret_cast<volatile uint64_t*>(cb+off);};
  auto wq=[&](unsigned off,uint64_t v){*reinterpret_cast<volatile uint64_t*>(cb+off)=v;__asm__ volatile("dsb sy":::"memory");};
  auto hr=[hc](unsigned off){return a31_ufs_read32(hc,off);};
  auto hw=[hc](unsigned off,uint32_t v){
    if(off!=0x50&&off!=0x54&&off!=0x60&&off!=0x58)panic("A31 SCSI: HC write refused");
    *reinterpret_cast<volatile uint32_t*>(hc+off)=v;__asm__ volatile("dsb sy":::"memory");
  };
  auto sw=[gr0](unsigned off,uint32_t v){
    if(off<0x800||off>=0x1000||(off&3))panic("A31 SCSI: route write refused");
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
  A31ScsiBatch batch;A31S1Result s1;
  // The outer guard stops an idle firmware queue and never restores it after work.
  A31QueueResult q=a31_queue_transaction(hr,[&](unsigned o,uint32_t v){if(o!=0x60||v>1)panic("A31 SCSI: guard write refused");hw(o,v);},[](){IODelay(100);},[&](){
    auto now=a31_smmu_occupancy(sr);
    if(now.status||now.gfsr||now.candidate!=before.candidate)return 2U;
    s1=a31_s1_session(before.candidate,tp,pa,cr,cw,cq,wq,[](){IODelay(1);},false,true,[&](){
      batch=a31_scsi_batch(va,[&](const A31ScsiRequest &req){
        return a31_scsi_transfer(before.candidate,before.groups,va,req,hr,hw,sr,sw,
          [&](unsigned off){return cr(0,off);},cache,sync,[](){IODelay(100);});
      });
      return batch.isolated?2U:(batch.abort?1U:0U);
    });
    return 2U;
  });

  // All command buffers, page tables and CB configuration remain retained.
  // No automatic wake, retry, or host-to-device SCSI data transfer exists.
  for(unsigned i=0;i<batch.attempted;++i){auto &v=batch.lun[i];auto &r=v.transfer;
    kprintf("A31RD L%u stage%u tr%u clean%u scsi%x sense%02x/%02x/%02x cap%08x bs%u crc%08x/%08x sig%08x/%08x\n",
      i,v.stage,r.status,r.cleanup,r.response.scsi,r.response.senseKey,r.response.asc,r.response.ascq,
      v.last,v.blockBytes,v.crc[0],v.crc[1],v.signature[0],v.signature[1]);
  }
  panic("A31 UFS SCSI READ ONLY - INTENTIONAL STOP\npa=%llx tables=%llx cb=%u\n"
    "luns=%u commands=%u abort=%u isolated=%u\n"
    "s1=%u primary=%u cleanup=%u retained=%u quiesced=%u queue=%u rsr=%u\n"
    "fsr=%x gfsr=%x db=%x No storage writes; memory retained",
    pa,tp,before.candidate,batch.attempted,batch.commands,batch.abort,batch.isolated,
    s1.status,s1.primaryStatus,s1.restoreStep,s1.retained,s1.quiesced,q.status,hr(0x60),cr(0,0x58),sr(0x48),hr(0x58));
}
