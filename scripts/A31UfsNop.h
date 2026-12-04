// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
// Pure descriptor codec only. No MMIO, DMA submission, allocation or ownership.
// Layout follows pinned UniXNU/ShengUfs NativeUfs.cpp:554-596 NOP branch.
static bool a31_ufs_nop_encode(uint8_t *region, unsigned bytes,
                               uint64_t iova, uint8_t tag)
{
  // This experiment only supports the previously modeled 64KiB IOVA aperture.
  if (!region || bytes < 65536 || iova != 0x10000000ULL || !tag) return false;
  // Only slot 0 and the command/response region are initialized.
  for (unsigned i=0;i<32;++i) region[i]=0;
  for (unsigned i=4096;i<4096+1536;++i) region[i]=0;
  auto le32=[&](unsigned off,uint32_t value){
    for(unsigned j=0;j<4;++j) region[off+j]=uint8_t(value>>(8*j));
  };
  le32(0,0x10000000U); // UFS storage command, no data direction
  le32(8,0x0fU);       // OCS invalid/uncompleted sentinel
  le32(16,uint32_t(iova+4096));le32(20,0);
  le32(24,128U|(128U<<16)); // response capacity 512 B, offset 512 B (dwords)
  le32(28,256U<<16);        // PRDT offset 1024 B, zero PRDT entries
  region[4096]=0x00;        // NOP OUT
  region[4096+3]=tag;
  return true;
}
// Caller must independently prove completion and invalidate DMA-written cache
// lines BEFORE supplying this snapshot. Empty/stale buffers must not pass.
// 1=input, 2=not completed, 3=OCS, 4=type, 5=tag, 6=response, 7=data segment.
static unsigned a31_ufs_nop_response(const uint8_t *slot,unsigned slotBytes,
                                     const uint8_t *response,unsigned responseBytes,
                                     uint8_t tag,bool completed)
{
  if(!slot || slotBytes<32 || !response || responseBytes<32 || !tag)return 1;
  if(!completed)return 2;
  if(slot[8] || slot[9] || slot[10] || slot[11])return 3;
  if(response[0]!=0x20)return 4; // NOP IN, never accept COMMAND/QUERY responses
  if(response[3]!=tag)return 5;
  if(response[6])return 6;
  if(response[10] || response[11])return 7;
  return 0;
}
