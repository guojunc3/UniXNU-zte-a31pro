// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
// Pure host-testable codec. No MMIO/submission; only whitelisted read-only
// operations. Pinned UniXNU/ShengUfs NativeUfs.cpp:496-551, RootCommands.h:216-300.
//
// ReadFirstBlock is the probe's guard: exactly one block at LBA 0 or 1, so the
// first bring-up could only ever touch the protective MBR and the GPT header.
// Read10 is the same READ(10) command without that guard, for the block device
// driver that has to read whole partitions. Its own bounds are enforced here.
//
// Write10 exists for one narrow purpose: a crash log the panel cannot carry.
// The panel shows 57 lines and the ring behind it is volatile, so a failure that
// scrolls away is lost. Writing the trace to a partition turns the next boot
// into a file read instead of a photograph. It is deliberately a separate op
// with its own bounds rather than a flag on Read10, so no existing read path can
// acquire a write by accident.
enum class A31ScsiOp { Inquiry, Ready, Capacity, ReadFirstBlock, Read10, Write10, SyncCache };
struct A31ScsiRequest {
  A31ScsiOp op=A31ScsiOp::Inquiry;
  uint8_t lun=0,tag=1;
  uint32_t blockBytes=0,lastLba=0,lba=0;
  // Read10 only: how many blocks to read. One block is the only shape the
  // probe ever submitted, so a driver that wants more says so explicitly.
  uint8_t blocks=1;
};
static uint32_t a31_be32(const uint8_t *p)
{return (uint32_t(p[0])<<24)|(uint32_t(p[1])<<16)|(uint32_t(p[2])<<8)|p[3];}
// The data region starts at offset 0x2000 of the 64 KiB command buffer, so the
// most one command can carry is 0xe000 bytes. a31_s1_tables maps exactly
// 16 * 4 KiB pages at IOVA 0x10000000, which is the same 64 KiB window, so this
// number is the intersection of the buffer and the mapping rather than a guess.
static constexpr unsigned a31_scsi_max_read_bytes = 65536 - 8192;
static bool a31_scsi_encode(uint8_t *region,unsigned bytes,const A31ScsiRequest &r,uint32_t *expected)
{
  if(!region||bytes<65536||!expected||r.lun>5||!r.tag)return false;
  uint8_t cdb[16]={};uint32_t length=0;
  // Set by the two blocked-transfer cases below and consumed after the switch,
  // where the UTRD direction bits and the UPIU command flags are written. Read
  // is the only direction anything has exercised so far, so write defaults off.
  bool write=false;
  switch(r.op){
    case A31ScsiOp::Inquiry:cdb[0]=0x12;cdb[4]=36;length=36;break;
    case A31ScsiOp::Ready:break;
    case A31ScsiOp::Capacity:cdb[0]=0x25;length=8;break;
    case A31ScsiOp::ReadFirstBlock:
      // Initial validation is deliberately limited to one block at LBA0 or 1.
      // Capacity must have been validated from this same LUN before this call.
      if(r.lba>1||r.lba>r.lastLba||r.lastLba==0xffffffffU||r.blockBytes<512||
         r.blockBytes>4096||(r.blockBytes&(r.blockBytes-1)))return false;
      cdb[0]=0x28;cdb[5]=uint8_t(r.lba);cdb[8]=1;length=r.blockBytes;break;
    case A31ScsiOp::Read10: {
      // The block device path. Same READ(10) opcode, but any LBA the capacity
      // reported and up to 65535 blocks, bounded by the transfer area below.
      // Every bound the probe relied on is re-checked here instead of assumed:
      // the LBA must be inside the LUN, the run must not wrap past it, and the
      // byte count must fit the single PRDT entry a31_scsi_encode writes.
      if(r.lastLba==0xffffffffU||r.blockBytes<512||r.blockBytes>4096||
         (r.blockBytes&(r.blockBytes-1)))return false;
      if(!r.blocks||r.lba>r.lastLba||uint64_t(r.lba)+r.blocks-1>r.lastLba)return false;
      const uint64_t bytes=uint64_t(r.blocks)*r.blockBytes;
      // The stage-1 tables map IOVA 0x10000000..0x1000ffff (sixteen 4 KiB
      // pages) and the data starts at region offset 0x2000, so 57344 bytes are
      // addressable. Callers split larger runs themselves; saying so here keeps
      // the limit next to the reason instead of in the driver's arithmetic.
      if(bytes>a31_scsi_max_read_bytes)return false;
      cdb[0]=0x28;
      cdb[2]=uint8_t(r.lba>>24);cdb[3]=uint8_t(r.lba>>16);
      cdb[4]=uint8_t(r.lba>>8);cdb[5]=uint8_t(r.lba);
      cdb[7]=uint8_t(r.blocks>>8);cdb[8]=uint8_t(r.blocks);
      length=uint32_t(bytes);break;
    }
    case A31ScsiOp::Write10: {
      // WRITE(10) is READ(10) with opcode 0x2a and the opposite data direction.
      // Every bound above is repeated rather than shared with Read10 so that a
      // later change to the read limits cannot silently widen the write path.
      if(r.lastLba==0xffffffffU||r.blockBytes<512||r.blockBytes>4096||
         (r.blockBytes&(r.blockBytes-1)))return false;
      if(!r.blocks||r.lba>r.lastLba||uint64_t(r.lba)+r.blocks-1>r.lastLba)return false;
      const uint64_t bytes=uint64_t(r.blocks)*r.blockBytes;
      if(bytes>a31_scsi_max_read_bytes)return false;
      cdb[0]=0x2a;
      cdb[2]=uint8_t(r.lba>>24);cdb[3]=uint8_t(r.lba>>16);
      cdb[4]=uint8_t(r.lba>>8);cdb[5]=uint8_t(r.lba);
      cdb[7]=uint8_t(r.blocks>>8);cdb[8]=uint8_t(r.blocks);
      length=uint32_t(bytes);write=true;break;
    }
    case A31ScsiOp::SyncCache:
      // SYNCHRONIZE CACHE(10), no data. The UFS write cache is volatile unless this
      // is issued, so a trace written without it survives only until the next reset.
      if(r.lun>5)return false;
      cdb[0]=0x35;
      cdb[2]=uint8_t(r.lba>>24);cdb[3]=uint8_t(r.lba>>16);
      cdb[4]=uint8_t(r.lba>>8);cdb[5]=uint8_t(r.lba);
      cdb[7]=uint8_t(r.blocks>>8);cdb[8]=uint8_t(r.blocks);
      break;
    default:return false;
  }
  for(unsigned i=0;i<32;++i)region[i]=0;
  for(unsigned i=4096;i<4096+1536;++i)region[i]=0;
  // The data area is only ours to clear when the device is about to fill it. On a
  // write the caller has already staged the payload there, so clearing it here
  // would hand the device a block of zeroes -- which is exactly what happened
  // before this guard: the write reported GOOD and the partition stayed empty.
  if(!write){for(unsigned i=8192;i<8192+4096;++i)region[i]=0;}
  auto le32=[&](unsigned off,uint32_t v){for(unsigned j=0;j<4;++j)region[off+j]=uint8_t(v>>(8*j));};
  auto be32=[&](unsigned off,uint32_t v){for(unsigned j=0;j<4;++j)region[off+j]=uint8_t(v>>(8*(3-j)));};
  // Transfer direction, taken from UfsDxe's own constants: UTP_DEVICE_TO_HOST
  // is 0x04000000 (2<<25) and UTP_HOST_TO_DEVICE is 0x02000000 (1<<25), while the
  // UPIU command flags use UPIU_CMD_FLAGS_READ 0x40 and UPIU_CMD_FLAGS_WRITE
  // 0x20. The read form matches what the probe has been running since S-050.
  le32(0,0x10000000U|(length?(write?(1U<<25):(2U<<25)):0));le32(8,15);
  le32(16,0x10001000U);le32(20,0);le32(24,128U|(128U<<16));
  le32(28,(length?1U:0U)|(256U<<16));
  region[4096]=1;region[4097]=length?(write?0x20:0x40):0;region[4098]=r.lun;region[4099]=r.tag;
  be32(4096+12,length);
  for(unsigned i=0;i<16;++i)region[4096+16+i]=cdb[i];
  if(length){le32(4096+1024,0x10002000U);le32(4096+1024+12,length-1);}
  *expected=length;return true;
}
struct A31ScsiResponse {
  unsigned status=0,scsi=0xff,response=0xff;
  uint32_t residual=0;
  unsigned senseKey=0xff,asc=0xff,ascq=0xff;
};
// Requires independently completed transfer and cache-invalidate before snapshot.
// status1 inputs,2 incomplete,3 OCS,4 header,5 bounded sense,6 SCSI result,
// 7 residual/underflow/overflow; data is usable only when status==0.
static A31ScsiResponse a31_scsi_response(const uint8_t *region,unsigned bytes,
  const A31ScsiRequest &r,bool completed)
{
  A31ScsiResponse out;
  if(!region||bytes<65536||r.lun>5||!r.tag){out.status=1;return out;}
  if(!completed){out.status=2;return out;}
  if(region[8]||region[9]||region[10]||region[11]){out.status=3;return out;}
  const uint8_t *rsp=region+4608;
  unsigned segment=(unsigned(rsp[10])<<8)|rsp[11];
  out.response=rsp[6];out.scsi=rsp[7];out.residual=a31_be32(rsp+12);
  if(rsp[0]!=0x21||rsp[2]!=r.lun||rsp[3]!=r.tag||rsp[8]||segment>480){out.status=4;return out;}
  if(segment){
    if(segment<2){out.status=5;return out;}
    unsigned length=(unsigned(rsp[32])<<8)|rsp[33];
    if(length>segment-2){out.status=5;return out;}
    const uint8_t *sense=rsp+34;unsigned format=sense[0]&0x7f;
    if(length>=14&&(format==0x70||format==0x71)){
      out.senseKey=sense[2]&15;out.asc=sense[12];out.ascq=sense[13];
    }else if(length>=4&&(format==0x72||format==0x73)){
      out.senseKey=sense[1]&15;out.asc=sense[2];out.ascq=sense[3];
    }
  }
  if(out.response||out.scsi){out.status=6;return out;}
  if((rsp[1]&0x60)||out.residual||segment){out.status=7;return out;}
  return out;
}
static bool a31_scsi_capacity(const uint8_t *data,unsigned bytes,uint32_t *last,uint32_t *blockBytes)
{
  if(!data||bytes!=8||!last||!blockBytes)return false;
  uint32_t l=a31_be32(data),b=a31_be32(data+4);
  // 0xffffffff requires READ CAPACITY(16), outside the initial probe contract.
  if(l==0xffffffffU||b<512||b>4096||(b&(b-1)))return false;
  *last=l;*blockBytes=b;return true;
}
