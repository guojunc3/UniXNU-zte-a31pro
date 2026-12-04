// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include "A31UfsNop.h"
struct A31NopResult {
  unsigned status=0, cleanup=0, response=0, polls=0, slot=0xffffffffU;
  bool routed=false, submitted=false, completed=false, stopped=false, detached=false;
  uint32_t hcs=0, is=0, db=0, ocs=15;
};
// Called only with original queue already stopped and the owned CB enabled.
// No return path restarts the firmware list. All memory remains retained.
// status 1 precondition, 2 route readback, 3 route sync, 4 list setup,
// 5 start, 6 completion timeout, 7 transport fault, 8 invalid NOP response.
// cleanup 1 stop timeout, 2 outstanding transaction, 3 route changed,
// 4 invalidate readback, 5 sync, 6 restore invalid entry. Nonzero => quarantine.
template<class HRead,class HWrite,class SRead,class SWrite,class Cache,class Sync,class Delay>
static A31NopResult a31_ufs_nop_transport(unsigned bank,unsigned groups,uint8_t *memory,
  HRead hr,HWrite hw,SRead sr,SWrite sw,Cache cache,Sync sync,Delay delay)
{
  A31NopResult r;
  if(bank>=128 || !groups || groups>255 || !memory)return r.status=1,r;
  uint32_t smrs[255]={},s2crs[255]={};
  const uint32_t scr0=sr(0),idr0=sr(0x20),idr1=sr(0x24),idr2=sr(0x28);
  auto hcSafe=[&](){return hr(0x34)==1&&(hr(0x30)&15)==15&&hr(0x24)==0&&
    !hr(0x58)&&!hr(0x78)&&!hr(0x80)&&!(hr(0x20)&0x71880U);};
  if((idr0&255)!=groups || !(idr0&(1U<<27)) || (idr0&(1U<<8)) ||
     (scr0&8) || sr(0x48) || hr(0x60)!=0 || !hcSafe())return r.status=1,r;
  for(unsigned i=0;i<groups;++i){
    uint32_t s=smrs[i]=sr(0x800+4*i),c=s2crs[i]=sr(0xc00+4*i);
    if(!(s&0x80000000U)){r.slot=i;continue;}
    unsigned type=(c>>16)&3;
    if((((s^0xe0U)&0x7fffU&~((s>>16)&0x7fffU))==0) || type==3 ||
      (type==0&&(c&255)==bank))return r.status=1,r;
  }
  if(r.slot==0xffffffffU)return r.status=1,r;
  const unsigned so=0x800+4*r.slot,co=0xc00+4*r.slot;
  const uint32_t oldSmr=smrs[r.slot],oldS2cr=s2crs[r.slot];
  auto routes=[&](bool ours){
    if(sr(0)!=scr0||sr(0x20)!=idr0||sr(0x24)!=idr1||sr(0x28)!=idr2||sr(0x48))return false;
    for(unsigned i=0;i<groups;++i){
      uint32_t s=ours&&i==r.slot?0x800000e0U:smrs[i];
      uint32_t c=ours&&i==r.slot?bank:s2crs[i];
      if(sr(0x800+4*i)!=s||sr(0xc00+4*i)!=c)return false;
    }
    return true;
  };
  if(!routes(false)||!a31_ufs_nop_encode(memory,65536,0x10000000,0x5a))return r.status=1,r;
  // Source stopped and empty; construct disabled entry before publishing valid.
  sw(so,0xe0);sw(co,bank);
  if(sr(so)!=0xe0||sr(co)!=bank){r.status=2;}
  else {sw(so,0x800000e0U);r.routed=true;if(!routes(true))r.status=2;}
  if(!r.status&&!sync())r.status=3;
  if(!r.status){
    cache(false); // clean descriptors to PoC + barrier, before enabling hardware
    hw(0x50,0x10000000U);hw(0x54,0);
    if(hr(0x50)!=0x10000000U||hr(0x54)!=0)r.status=4;
  }
  if(!r.status){
    if(!routes(true)||!hcSafe()||hr(0x60)!=0)r.status=7;
    else {hw(0x60,1);if(hr(0x60)!=1)r.status=5;}
  }
  if(!r.status){
    if(!hcSafe()||!routes(true))r.status=7;
    else {
      hw(0x58,1);r.submitted=true;
      for(;r.polls<1000;++r.polls){
        if((hr(0x20)&0x71880U)||sr(0x48)){r.status=7;break;}
        if(!(hr(0x58)&1)){r.completed=true;break;}
        delay(); // kernel glue: 100us; no automatic retransmission
      }
      if(!r.completed&&!r.status)r.status=6;
      if(r.completed){
        cache(true); // invalidate DMA-written lines before interpreting OCS/UPIU
        r.ocs=memory[8];
        r.response=a31_ufs_nop_response(memory,32,memory+4608,512,0x5a,true);
        if(r.response)r.status=8;
      }
    }
  }
  r.hcs=hr(0x30);r.is=hr(0x20);r.db=hr(0x58);
  // Never clear an outstanding doorbell to fabricate completion. Stop only.
  hw(0x60,0);
  for(unsigned i=0;i<1000;++i){if(hr(0x60)==0){r.stopped=true;break;}delay();}
  if(!r.stopped){r.cleanup=1;return r;}
  if(hr(0x58)||hr(0x78)||hr(0x80)){r.cleanup=2;return r;}
  // Reject concurrent changes instead of overwriting someone else's route.
  bool expected=r.routed?routes(true):(sr(so)==0xe0&&sr(co)==bank);
  if(!expected){r.cleanup=3;return r;}
  sw(so,0xe0);
  if(sr(so)!=0xe0){r.cleanup=4;return r;}
  if(!sync()){r.cleanup=5;return r;}
  sw(co,oldS2cr);sw(so,oldSmr);
  if(!routes(false)){r.cleanup=6;return r;}
  r.detached=true;
  return r;
}
