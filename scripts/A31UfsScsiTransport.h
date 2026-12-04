// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include "A31UfsScsi.h"
#include "A31SmmuFault.h"
struct A31ScsiTransfer {
  unsigned status=0,cleanup=0,polls=0,slot=0xffffffffU;
  bool submitted=false,completed=false,stopped=false,detached=false;
  uint32_t fsr=0,gfsr=0,is=0;
  A31ScsiResponse response;
};
// One command per routing transaction; list is stopped before any memory reuse.
// No retry, no firmware restart, and no unmapping an outstanding DMA request.
// status: 1 precondition/codec,2 route,3 sync,4 list,5 start,6 timeout,
// 7 hardware/CB fault,8 protocol,9 completed non-GOOD SCSI (safe LUN skip).
template<class HR,class HW,class SR,class SW,class CR,class Cache,class Sync,class Delay>
static A31ScsiTransfer a31_scsi_transfer(unsigned bank,unsigned groups,uint8_t *mem,
 const A31ScsiRequest &req,HR hr,HW hw,SR sr,SW sw,CR cr,Cache cache,Sync sync,Delay delay)
{
  A31ScsiTransfer r;
  if(bank>=128||!groups||groups>255||!mem){r.status=1;return r;}
  uint32_t smrs[255]={},s2crs[255]={};
  const uint32_t scr=sr(0),i0=sr(0x20),i1=sr(0x24),i2=sr(0x28);
  auto fault=[&](){r.fsr=cr(0x58);r.gfsr=sr(0x48);r.is=hr(0x20);
    return !a31_smmu_fsr_clean(r.fsr)||r.gfsr||(r.is&0x71880U);};
  auto safe=[&](){return hr(0x34)==1&&(hr(0x30)&15)==15&&!hr(0x24)&&!hr(0x58)&&!hr(0x78)&&!hr(0x80);};
  if((i0&255)!=groups||!(i0&(1U<<27))||(i0&(1U<<8))||(scr&8)||hr(0x60)||!safe()||fault()){r.status=1;return r;}
  for(unsigned n=0;n<groups;++n){
    uint32_t s=smrs[n]=sr(0x800+4*n),c=s2crs[n]=sr(0xc00+4*n);
    if(!(s&0x80000000U)){r.slot=n;continue;}
    unsigned type=(c>>16)&3;
    if(!((s^0xe0U)&0x7fffU&~((s>>16)&0x7fffU))||type==3||(type==0&&(c&255)==bank)){r.status=1;return r;}
  }
  if(r.slot==0xffffffffU){r.status=1;return r;}
  unsigned so=0x800+4*r.slot,co=0xc00+4*r.slot;
  auto stable=[&](bool ours){
    if(sr(0)!=scr||sr(0x20)!=i0||sr(0x24)!=i1||sr(0x28)!=i2||sr(0x48))return false;
    for(unsigned n=0;n<groups;++n)if(sr(0x800+4*n)!=(ours&&n==r.slot?0x800000e0U:smrs[n])||sr(0xc00+4*n)!=(ours&&n==r.slot?bank:s2crs[n]))return false;
    return true;
  };
  uint32_t expected=0;
  if(!stable(false)||!a31_scsi_encode(mem,65536,req,&expected)){r.status=1;return r;}
  bool routed=false;
  sw(so,0xe0);sw(co,bank);
  if(sr(so)!=0xe0||sr(co)!=bank)r.status=2;
  else {sw(so,0x800000e0U);routed=true;if(!stable(true))r.status=2;}
  if(!r.status&&!sync())r.status=3;
  if(!r.status&&fault())r.status=7;
  if(!r.status){
    cache(false);hw(0x50,0x10000000U);hw(0x54,0);
    if(hr(0x50)!=0x10000000U||hr(0x54))r.status=4;
  }
  if(!r.status){
    if(!stable(true)||!safe()||hr(0x60)||fault())r.status=7;
    else {hw(0x60,1);if(hr(0x60)!=1)r.status=5;}
  }
  if(!r.status){
    if(!safe()||!stable(true)||fault())r.status=7;
    else {
      hw(0x58,1);r.submitted=true;
      for(;r.polls<1000;++r.polls){
        if(fault()){r.status=7;break;}
        if(!(hr(0x58)&1)){r.completed=true;break;}
        delay();
      }
      if(!r.completed&&!r.status)r.status=6;
      if(r.completed){
        cache(true);
        if(fault())r.status=7;
        else {r.response=a31_scsi_response(mem,65536,req,true);
          if(r.response.status)r.status=r.response.status==6&&!r.response.response&&r.response.scsi?9:8;}
      }
    }
  }
  // Always stop, but detach only if both command queues are empty.
  hw(0x60,0);
  for(unsigned n=0;n<1000;++n){if(!hr(0x60)){r.stopped=true;break;}delay();}
  if(!r.stopped){r.cleanup=1;return r;}
  // FSR.SS means a stalled SMMU transaction can survive HC completion.
  // Do not detach its route or disable its context without an explicit abort.
  if(hr(0x58)||hr(0x78)||hr(0x80)||(cr(0x58)&0x40000000U)){r.cleanup=2;return r;}
  if(fault()&&!r.status)r.status=7;
  if(!(routed?stable(true):(sr(so)==0xe0&&sr(co)==bank))){r.cleanup=3;return r;}
  sw(so,0xe0);if(sr(so)!=0xe0){r.cleanup=4;return r;}
  if(!sync()){r.cleanup=5;return r;}
  sw(co,s2crs[r.slot]);sw(so,smrs[r.slot]);
  if(!stable(false)){r.cleanup=6;return r;}
  r.detached=true;return r;
}
struct A31LunReadResult {
  unsigned stage=0; // 1 inquiry,2 ready,3 capacity,4 block0,5 block1,6 all complete
  A31ScsiTransfer transfer;
  uint32_t last=0,blockBytes=0,crc[2]={},signature[2]={};
  char vendor[9]={},product[17]={};
};
static uint32_t a31_scsi_crc(const uint8_t *p,unsigned size)
{uint32_t c=~0U;for(unsigned n=0;n<size;++n){c^=p[n];for(unsigned b=0;b<8;++b)c=(c>>1)^(0xedb88320U&(0U-(c&1)));}return ~c;}
struct A31ScsiBatch {unsigned attempted=0,commands=0,abort=0;bool isolated=false;A31LunReadResult lun[6];};
template<class Execute>
static A31ScsiBatch a31_scsi_batch(uint8_t *mem,Execute execute)
{
  A31ScsiBatch out;
  for(unsigned lun=0;lun<6;++lun){
    auto &v=out.lun[lun];++out.attempted;
    for(unsigned stage=1;stage<=5;++stage){
      A31ScsiRequest req;req.lun=uint8_t(lun);req.tag=uint8_t(1+lun*5+stage);
      req.op=stage==1?A31ScsiOp::Inquiry:stage==2?A31ScsiOp::Ready:stage==3?A31ScsiOp::Capacity:A31ScsiOp::ReadFirstBlock;
      req.blockBytes=v.blockBytes;req.lastLba=v.last;req.lba=stage==5?1:0;
      v.stage=stage;++out.commands;v.transfer=execute(req);
      if(v.transfer.cleanup||!v.transfer.detached){out.abort=1;out.isolated=true;return out;}
      if(v.transfer.status){if(v.transfer.status!=9){out.abort=2;return out;}break;}
      const uint8_t *data=mem+8192;
      if(stage==1){for(unsigned j=0;j<8;++j)v.vendor[j]=data[8+j]>=32&&data[8+j]<127?char(data[8+j]):'?';for(unsigned j=0;j<16;++j)v.product[j]=data[16+j]>=32&&data[16+j]<127?char(data[16+j]):'?';}
      if(stage==3&&!a31_scsi_capacity(data,8,&v.last,&v.blockBytes)){v.transfer.status=10;break;}
      if(stage>=4){v.crc[stage-4]=a31_scsi_crc(data,v.blockBytes);v.signature[stage-4]=a31_be32(data);}
      if(stage==5)v.stage=6;
    }
  }
  return out;
}
