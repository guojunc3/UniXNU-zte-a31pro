// SPDX-License-Identifier: BSD-2-Clause-Patent
// No SMMU/list-base/doorbell writes. One bounded stop/restore round trip only.
struct A31QueueResult {
  unsigned status=0, stopPolls=0, restorePolls=0;
  uint32_t originalRsr=0, finalRsr=0;
  bool stopIssued=false, restored=false;
};
// status: 1 precondition, 2 stop timeout, 3 state changed while stopped,
// 4 restore timeout, 5 state changed after restore. Never auto-retry.
template<class Read, class Write, class Delay, class Work>
static A31QueueResult a31_queue_transaction(Read read, Write write, Delay delay, Work work)
{
  A31QueueResult r;
  const uint32_t listLo=read(0x50), listHi=read(0x54);
  r.originalRsr=read(0x60);
  auto unchanged=[&]() {
    return read(0x50)==listLo && read(0x54)==listHi && read(0x24)==0 &&
      read(0x58)==0 && read(0x78)==0 && read(0x80)==0 &&
      read(0x34)==1 && (read(0x30)&15)==15 && !(read(0x20)&0x71880U);
  };
  if(r.originalRsr>1 || !unchanged()) {r.status=1;return r;}
  if(r.originalRsr) {write(0x60,0);r.stopIssued=true;}
  for(;r.stopPolls<1000;++r.stopPolls) {
    if(read(0x60)==0) break;
    delay();
  }
  if(r.stopPolls==1000) {r.status=2;r.finalRsr=read(0x60);return r;}
  // If anything changed, quarantine without restarting an uncertain queue.
  if(!unchanged()) {r.status=3;r.finalRsr=read(0x60);return r;}
  unsigned workStatus=work(); // 0 success, 1 failed but restored, 2 quarantine.
  if(workStatus>1) {r.status=7;r.finalRsr=read(0x60);return r;}
  if(!unchanged() || read(0x60)!=0) {r.status=3;r.finalRsr=read(0x60);return r;}
  if(r.originalRsr) write(0x60,1);
  for(;r.restorePolls<1000;++r.restorePolls) {
    if(read(0x60)==r.originalRsr) break;
    delay();
  }
  r.finalRsr=read(0x60);
  if(r.restorePolls==1000) {r.status=4;return r;}
  if(!unchanged()) {r.status=5;return r;}
  r.restored=true;
  if(workStatus) r.status=6;
  return r;
}
template<class Read, class Write, class Delay>
static A31QueueResult a31_queue_roundtrip(Read read, Write write, Delay delay)
{
  return a31_queue_transaction(read,write,delay,[](){return 0U;});
}
static bool a31_dma_range(uint64_t pa, uint64_t bytes, uint64_t contiguous, bool wide)
{
  const uint64_t end=wide?(1ULL<<36):(1ULL<<32);
  return pa && bytes && !(pa&4095) && contiguous>=bytes && pa<end && bytes<=end-pa;
}
