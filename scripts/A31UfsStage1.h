// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
// Bounded ARM64 stage-1 tables: 32-bit IOVA, 36-bit PA, 4KiB granule.
// Three owned pages L1->L2->L3; exactly sixteen RW/XN normal-NC pages.
// Register/descriptor basis: Linux v6.12 arm-smmu.h/c, io-pgtable-arm.c.
static bool a31_s1_tables(uint64_t *tables, uint64_t tablePa, uint64_t dataPa)
{
  constexpr uint64_t limit=1ULL<<36;
  if(!tables || !tablePa || (tablePa&4095) || !dataPa || (dataPa&4095) ||
     tablePa>limit-12288 || dataPa>limit-65536 ||
     (tablePa<dataPa+65536 && dataPa<tablePa+12288)) return false;
  for(unsigned i=0;i<1536;++i) tables[i]=0;
  // IOVA 0x10000000: L1[0], L2[128], L3[0..15].
  tables[0]=(tablePa+4096)|3;
  tables[512+128]=(tablePa+8192)|3;
  for(unsigned i=0;i<16;++i)
    tables[1024+i]=(dataPa+uint64_t(i)*4096)|(3ULL<<53)|(1ULL<<11)|(1ULL<<10)|(1ULL<<6)|3;
  return true;
}
struct A31S1Result {
  unsigned status=0, tested=0, guards=0;
  bool changed=false, restored=false;
  // Retained mode never claims transparent restoration or releases memory.
  bool retained=false, quiesced=false;
  uint64_t firstPar=0;
  // Preserve the original error when cleanup overrides status with 6.
  unsigned primaryStatus=0, restoreStep=0;
  unsigned configRegion=0, configOffset=0, restoreRegion=0, restoreOffset=0;
  uint64_t configExpected=0, configObserved=0, restoreExpected=0, restoreObserved=0;
};
// Read/Write region: 0=CB, 1=GR1. 64-bit MMIO via separate callbacks.
// Preconditions (queue stopped, entire SMR/S2CR table stable, CB unreferenced)
// belong to the caller. This routine NEVER changes stream routing.
// status 1 unsafe initial state, 2 config readback, 3 sync timeout,
// 4 ATS timeout, 5 wrong mapping/guard, 6 restoration failed.
// Cleanup failure means caller must quarantine and retain memory, never restart.
template<class Read,class Write,class Read64,class Write64,class Delay,class Work>
static A31S1Result a31_s1_session(unsigned bank,uint64_t tablePa,uint64_t dataPa,
  Read read,Write write,Read64 read64,Write64 write64,Delay delay,bool atos,bool retain,Work work)
{
  A31S1Result r;
  if((retain&&atos) || bank>=128 || !tablePa || (tablePa&4095) || tablePa>(1ULL<<36)-12288 ||
     !dataPa || (dataPa&4095) || dataPa>(1ULL<<36)-65536 ||
     (tablePa<dataPa+65536 && dataPa<tablePa+12288) ||
     (read(0,0)&1) || read(0,0x58) || (atos && (read(0,0x8f0)&1))) {r.status=1;return r;}
  const unsigned cbOffs[]={0,0x10,0x30,0x38,0x3c};
  uint32_t old[5];for(unsigned i=0;i<5;++i)old[i]=read(0,cbOffs[i]);
  const uint32_t cbar=read(1,bank*4),cba2r=read(1,0x800+bank*4);
  const uint64_t ttbr0=read64(0x20),ttbr1=read64(0x28);
  // Change only Linux-defined TCR2 SEP/AS/PASIZE fields. Preserve every
  // other bit from the original read; still compare the FULL register.
  constexpr uint32_t tcr2Fields=(7U<<15)|(1U<<4)|15U;
  const uint32_t newTcr2=(old[1]&~tcr2Fields)|(7U<<15)|1U;
  auto sync=[&](){
    write(0,0x610,bank); // TLBIASID (stage 1), not stage-2 TLBIALL at 0x618.
    write(0,0x7f0,0xffffffffU); // QCOM_DUMMY_VAL, Linux qcom_smmu_tlb_sync.
    for(unsigned i=0;i<1000;++i){if(!(read(0,0x7f4)&1))return true;delay();}
    return false;
  };
  auto equal=[&](bool cleanup,unsigned region,unsigned off,uint64_t expected,uint64_t observed){
    if(expected==observed)return true;
    if(cleanup){r.restoreRegion=region;r.restoreOffset=off;r.restoreExpected=expected;r.restoreObserved=observed;}
    else {r.configRegion=region;r.configOffset=off;r.configExpected=expected;r.configObserved=observed;}
    return false;
  };
  auto restore=[&](){
    r.restoreStep=1;
    write(0,0,0);
    uint32_t disabled=read(0,0);
    if(!equal(true,0,0,0,disabled&1U))return false;
    // ATS must be complete before detaching tables.
    r.restoreStep=2;
    if(atos && (read(0,0x8f0)&1))return false;
    r.restoreStep=3;
    if(!sync())return false;
    r.restoreStep=4;
    // Restore context format first: it controls accesses to TCR/TTBR fields.
    // Verify it before writing registers through the restored interpretation.
    write(1,0x800+bank*4,cba2r);write(1,bank*4,cbar);
    if(!equal(true,1,0x800+bank*4,cba2r,read(1,0x800+bank*4)) ||
       !equal(true,1,bank*4,cbar,read(1,bank*4)))return false;
    write(0,0x10,old[1]);write(0,0x30,old[2]);
    write64(0x20,ttbr0);write64(0x28,ttbr1);
    write(0,0x38,old[3]);write(0,0x3c,old[4]);
    write(0,0,old[0]);
    r.restoreStep=5;
    if(!equal(true,0,0x20,ttbr0,read64(0x20)) || !equal(true,0,0x28,ttbr1,read64(0x28)) ||
       !equal(true,1,bank*4,cbar,read(1,bank*4)) || !equal(true,1,0x800+bank*4,cba2r,read(1,0x800+bank*4)))return false;
    for(unsigned i=0;i<5;++i)if(!equal(true,0,cbOffs[i],old[i],read(0,cbOffs[i])))return false;
    r.restoreStep=0;
    return true;
  };
  r.changed=true;r.retained=retain;
  write(0,0,0);
  write(1,0x800+bank*4,1);write(1,bank*4,0x1f300);
  write(0,0x10,newTcr2); // SEP upstream; PASIZE=36 bits; preserve unrelated fields.
  write(0,0x30,(1U<<23)|32); // EPD1, noncacheable walks, 4KiB, L1 start.
  const uint64_t newTtbr=tablePa|(uint64_t(bank)<<48);
  write64(0x20,newTtbr);write64(0x28,0);
  write(0,0x38,0x44);write(0,0x3c,0);
  if(!equal(false,0,0,0,read(0,0)) || !equal(false,1,0x800+bank*4,1,read(1,0x800+bank*4)) ||
     !equal(false,1,bank*4,0x1f300,read(1,bank*4)) || !equal(false,0,0x10,newTcr2,read(0,0x10)) ||
     !equal(false,0,0x30,(1U<<23)|32,read(0,0x30)) || !equal(false,0,0x20,newTtbr,read64(0x20)) ||
     !equal(false,0,0x28,0,read64(0x28)) || !equal(false,0,0x38,0x44,read(0,0x38)) ||
     !equal(false,0,0x3c,0,read(0,0x3c))) r.status=2;
  if(!r.status && !sync())r.status=3;
  // IHI0062D.c 16-317/318: ASIDPNE=0 is the coordinated namespace choice.
  // Retained CB-only experiment makes no private-ASID independence assumption.
  // Still require exact full-register readback; the legacy experiment stays strict.
  const uint32_t sctlr=retain?0x27U:0x1027U;
  if(!r.status){write(0,0,sctlr);if(!equal(false,0,0,sctlr,read(0,0)))r.status=2;}
  // Check all sixteen pages and adjacent guards with hardware ATS1PR.
  for(unsigned i=0;atos && !r.status && i<18;++i){
    const uint64_t iova=i<16?0x10000000ULL+uint64_t(i)*4096:(i==16?0x0ffff000ULL:0x10010000ULL);
    write64(0x800,iova);
    unsigned poll=0;for(;poll<1000;++poll){if(!(read(0,0x8f0)&1))break;delay();}
    if(poll==1000){r.status=4;break;}
    uint64_t par=read64(0x50);if(!i)r.firstPar=par;
    if(i<16){++r.tested;if((par&1) || (par&0x0000fffffffff000ULL)!=dataPa+uint64_t(i)*4096)r.status=5;}
    else {++r.guards;if(!(par&1))r.status=5;}
  }
  if(!r.status){
    // Work 2 means outstanding DMA/route teardown is uncertain: retain an
    // enabled CB and its memory rather than unmapping under a live client.
    unsigned w=work();
    if(w>1){r.status=8;r.primaryStatus=8;return r;}
    if(w)r.status=7;
  }
  r.primaryStatus=r.status;
  if(retain){
    // Uninitialized CBAR need not be replayable (IHI0062D.c 2-79/10-241).
    // Disable and synchronize, retain all descriptors and configuration, and
    // leave the transfer queue stopped. This is NOT successful restoration.
    r.restoreStep=1;write(0,0,0);
    if(!equal(true,0,0,0,read(0,0))){r.status=6;return r;}
    r.restoreStep=3;
    if(!sync()){r.status=6;return r;}
    r.quiesced=true;r.restoreStep=0;
    return r;
  }
  r.restored=restore();if(!r.restored)r.status=6;
  return r;
}
// Existing CB-only probes retain their exact no-work behavior.
template<class Read,class Write,class Read64,class Write64,class Delay>
static A31S1Result a31_s1_roundtrip(unsigned bank,uint64_t tablePa,uint64_t dataPa,
  Read read,Write write,Read64 read64,Write64 write64,Delay delay,bool atos=false,bool retain=false)
{
  return a31_s1_session(bank,tablePa,dataPa,read,write,read64,write64,delay,atos,retain,[](){return 0U;});
}
