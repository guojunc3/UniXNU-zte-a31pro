// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
// IHI0062D.c 16.5.9, PDF299/300; Linux v6.12 arm-smmu.h:198-222.
// Format[10:9] is read-only translation-scheme metadata, not a fault.
static inline uint32_t a31_smmu_fault_bits(uint32_t fsr){return fsr&0xc00001feU;}
static inline unsigned a31_smmu_format(uint32_t fsr){return (fsr>>9)&3U;}
static inline bool a31_smmu_fsr_clean(uint32_t fsr)
{
  // Treat any unknown/reserved set bit as unqualified; never clear a fault here.
  return (fsr&~0x600U)==0;
}
