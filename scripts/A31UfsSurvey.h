// SPDX-License-Identifier: BSD-2-Clause-Patent
// ARM SMMUv2 GR0 survey only. No context-bank accesses or register writes.
// ARM IHI 0062: IDR0.SMS[27], EXIDS[8], NUMSMRG[7:0];
// non-EXIDS SMR VALID[31], MASK[30:16], ID[14:0].
struct A31SmmuSurvey {
  uint32_t scr0, idr0, idr1, idr2, gfsr;
  unsigned status; // 0 complete, 1 no stream matching, 2 EXIDS, 3 invalid geometry
  unsigned groups, matches, stored;
  uint32_t index[4], smr[4], s2cr[4];
};

template <class Read>
static A31SmmuSurvey a31_smmu_survey(Read read)
{
  A31SmmuSurvey r = {};
  r.scr0 = read(0x00); r.idr0 = read(0x20); r.idr1 = read(0x24);
  r.idr2 = read(0x28); r.gfsr = read(0x48);
  r.groups = r.idr0 & 255U;
  if (!(r.idr0 & (1U << 27))) { r.status = 1; return r; }
  // Reject extended IDs even when the current client setting might disable them.
  if (r.idr0 & (1U << 8)) { r.status = 2; return r; }
  if (!r.groups || 0xc00U + r.groups * 4U > 0x1000U) {
    r.status = 3; return r;
  }
  for (unsigned i = 0; i < r.groups; ++i) {
    uint32_t smr = read(0x800U + 4U * i);
    if (!(smr & 0x80000000U)) continue;
    uint32_t mask = (smr >> 16) & 0x7fffU;
    if (((smr ^ 0xe0U) & 0x7fffU & ~mask) != 0) continue;
    uint32_t s2cr = read(0xc00U + 4U * i);
    ++r.matches;
    if (r.stored < 4) {
      unsigned j = r.stored++;
      r.index[j] = i; r.smr[j] = smr; r.s2cr[j] = s2cr;
    }
  }
  return r;
}
