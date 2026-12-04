// SPDX-License-Identifier: BSD-2-Clause-Patent
// ARM SMMUv2 occupancy planner. Reads GR0 only, never grants ownership.
struct A31SmmuOccupancy {
  unsigned status, groups, valid, freeGroups, matches, banks, s2banks;
  unsigned pages, pageBytes, candidate, candidateOffset, unstable;
  uint32_t scr0, idr0, idr1, idr2, gfsr;
};
template<class Read>
static A31SmmuOccupancy a31_smmu_occupancy(Read read)
{
  A31SmmuOccupancy r = {};
  r.candidate = 0xffffffffU;
  r.scr0=read(0); r.idr0=read(0x20); r.idr1=read(0x24);
  r.idr2=read(0x28); r.gfsr=read(0x48);
  r.groups=r.idr0&255U; r.banks=r.idr1&255U;
  r.s2banks=(r.idr1>>16)&255U;
  if (!(r.idr0&(1U<<27)) || (r.idr0&(1U<<8))) {r.status=1;return r;}
  r.pageBytes=1U<<(12+((r.idr1>>31)&1U));
  r.pages=1U<<(((r.idr1>>28)&7U)+1);
  // Restrict this experiment to the SM8350 FDT 1MiB aperture and 4KiB pages.
  if (!r.groups || !r.banks || r.banks>128 || r.s2banks>r.banks ||
      !(r.idr0&(1U<<30)) || r.pageBytes!=4096 || r.pages>128 ||
      (r.pages+r.banks)*r.pageBytes>0x100000U) {r.status=2;return r;}
  uint32_t smrs[255]={}, s2crs[255]={};
  bool used[128]={};
  for(unsigned i=0;i<r.groups;++i) {
    uint32_t s=smrs[i]=read(0x800+4*i);
    uint32_t c=s2crs[i]=read(0xc00+4*i);
    if (!(s&0x80000000U)) {++r.freeGroups;continue;}
    ++r.valid;
    uint32_t mask=(s>>16)&0x7fffU;
    if (((s^0xe0U)&0x7fffU&~mask)==0) ++r.matches;
    unsigned type=(c>>16)&3U, cb=c&255U;
    if (type==3 || (type==0 && cb>=r.banks)) {r.status=3;return r;}
    if(type==0) used[cb]=true;
  }
  // Reject a table which changed during inspection. This is not a global lock.
  for(unsigned i=0;i<r.groups;++i) {
    if(read(0x800+4*i)!=smrs[i] || read(0xc00+4*i)!=s2crs[i]) ++r.unstable;
  }
  if(read(0)!=r.scr0 || read(0x20)!=r.idr0 || read(0x24)!=r.idr1 || read(0x28)!=r.idr2) ++r.unstable;
  if(r.unstable) {r.status=4;return r;}
  // No stream repair/takeover: a matching UFS entry must be investigated first.
  if(r.matches) {r.status=5;return r;}
  for(unsigned n=r.banks;n>r.s2banks;--n) {
    unsigned cb=n-1;
    if(!used[cb]) {r.candidate=cb;r.candidateOffset=(r.pages+cb)*r.pageBytes;return r;}
  }
  r.status=6;
  return r;
}
