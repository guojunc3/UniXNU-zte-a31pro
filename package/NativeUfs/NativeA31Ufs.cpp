// SPDX-License-Identifier: BSD-2-Clause-Patent
//
// NativeA31Ufs: the UFS host of the ZTE A31 Pro (SM8350) as an IOKit service, and the
// block devices it publishes.
//
// What this file is and is not
// ----------------------------
// This is the root-device half of S-068. The read path it drives is the one S-050 proved on
// hardware: six LUNs, thirty commands, every one of them GOOD, reading block 0 (the protective
// MBR) and block 1 (the GPT header) of LUN0..LUN5 through a stage-1 table of our own on the
// Qualcomm SMMU. That probe stopped on purpose before anything could be published, so the port
// could reach `IOFindBSDRoot` (S-053) and mount a root at all (S-056) without ever writing to the
// controller. This driver is the same sequence without the stop: it keeps the context bank
// enabled and the sixteen pages of IOVA 0x10000000 mapped, then answers READ(10) from
// IOBlockStorageDevice on top of it.
//
// READ-ONLY, DELIBERATELY
//   The controller is left exactly as the bootloader handed it over: no clock, PHY, power-domain
//   or UniPro write, no host-controller reset, no attribute or descriptor update. The only
//   registers this driver writes are the doorbell, the transfer-request list base and the
//   interrupt/UTRLD bits the UFS specification requires around one command, and each of those
//   writes is bounded and read back. There is no write command anywhere below: A31ScsiOp has no
//   WRITE(10) member, and doAsyncReadWrite refuses kIODirectionOut. A root that is mounted from
//   this device can be read and booted, and cannot be damaged by it.
//
// WHY NO PERSONALITY ON A DEVICE-TREE NODE
//   The ADT this port generates has no ufshc node: DarwinBoot hands XNU /device-tree/arm-io with
//   the interrupt controller and nothing else (see reports/S052_S057_ROOT_BRINGUP.md). So the
//   driver cannot match an IOPlatformDevice. It matches IOResources instead, the same way
//   UniXNU-nx769j-xwsjjctz matches its HID services: IOResources is always present, the match is
//   compiled in by scripts/ufs_personality.py, and the class is only found because
//   configs/a31pro_defconfig puts libNativeA31Ufs.a in CONFIG_XNU_EXTRA_LD_ARCHIVES.
//
// WHY THE BLOCK DEVICE IS A SUBCLASS OF THE ORIGINAL CLASS
//   The prelinked IOStorageFamily in this kernelcache is the only IOBlockStorageDevice ABI there
//   is, so the window is a subclass of that exact class, bound slot by slot against the recorded
//   vtable by scripts/bind-a31pro-storage.py. Both class sizes are compile-time assertions here
//   and are re-checked at run time before the first device is created, because a subclass whose
//   storage does not match the original's object size corrupts the heap instead of failing.
//
// Boot arguments
//   a31-ufs-root=1     publish the block devices (default 1; 0 probes and publishes nothing)
//   a31-ufs-lun=N      publish LUN N only (default 0, the GPT disk)
//   a31-ufs-chunk=N    blocks per READ(10), 1..14 (default 14, the largest the transfer area holds)
//   a31-ufs-panic=1    stop on the first refusal with the numbers that explain it (default 0)
//
#include <IOKit/IOService.h>
#include <IOKit/IODeviceMemory.h>
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOLocks.h>
#include <IOKit/storage/IOBlockStorageDevice.h>
#include <IOKit/storage/IOStorage.h>
#include <pexpert/pexpert.h>
#include <libkern/libkern.h>

#include "A31SmmuFault.h"
#include "A31UfsScsi.h"
#include "A31UfsScsiTransport.h"
#include "A31UfsStage1.h"
#include "A31UfsOccupancy.h"
#include "A31UfsQueueGuard.h"

// The two sizes the audit recorded for the pinned original kernelcache. If either changes, the
// subclass below is not the class the vtable in that image was built for and nothing it does can
// be trusted.
static_assert(sizeof(IOService) == 0x88, "IOService layout differs from the original kernelcache");
static_assert(sizeof(IOBlockStorageDevice) == 0x90,
              "IOBlockStorageDevice layout differs from the original kernelcache");

namespace {

// SM8350 register windows, from the device's own evidence (reports/bringup-20261118-repair/
// UFS_SCSI_CANDIDATE.md and the runtime FDT ufshc@1d84000 / clock-controller@100000).
constexpr uint64_t kGr0Base = 0x15000000;   // SMMU GR0 (idr, sCR0, SMR/S2CR table)
constexpr uint64_t kGr1Base = 0x15001000;   // SMMU GR1 (CBAR/CBA2R)
constexpr uint64_t kUfsBase = 0x01d84000;   // UFS host controller
constexpr uint64_t kGccBase = 0x00177000;   // GCC page holding the UFS GDSC and AXI/AHB clocks
constexpr uint64_t kWindow = 0x1000;

// The command buffer and the stage-1 tables. 64 KiB is what a31_scsi_encode requires; 12 KiB is
// three page tables (L1 + L2 + L3), which is exactly what a31_s1_tables writes.
constexpr uint32_t kRegionBytes = 65536;
constexpr uint32_t kTableBytes = 12288;
// The data of a READ(10) lands at IOVA 0x10002000, i.e. 0x2000 into the region.
constexpr uint32_t kDataOffset = 8192;
constexpr uint32_t kMaxChunkBlocks = a31_scsi_max_read_bytes / 4096;   // 14 at 4 KiB blocks

constexpr uint32_t kBlockBytes = 4096;    // the LUNs report 4096-byte logical blocks
constexpr unsigned kMaxLuns = 6;
constexpr unsigned kLogLines = 24;

// The crash-log partition, straight from firmware/rawprogram4.xml: logdump lives on LUN 4 at
// sector 446579 and is 131072 sectors long, i.e. 512 MiB. It is Android's own scratch log
// area, so a trace written here cannot disturb the boot chain (unlike vm-bootsys_a, which
// holds our root filesystem). Only the first sector is ever touched for now.
constexpr uint32_t kLogLun = 4;
// rawprogram4.xml counts 4096-byte sectors, the same unit the LUNs report, so this is the LBA
// as written there with no conversion.
constexpr uint64_t kLogFirstBlock = 446579;

// The console trace lives further into the same partition, which has 131072 sectors:
//
//   446579        the probe block (A31LOG01), rewritten by logProbe() on every boot
//   446580        the trace header, rewritten after every successful flush
//   446581..      the trace data, kTraceBlocks blocks used as a ring
//
// Four MiB of ring is sixty-four full 64 KiB flushes. Any more and the host, which reads the
// whole region in one EDL transfer, would spend longer reading than the kernel spends writing.
constexpr uint32_t kTraceLun = kLogLun;
constexpr uint64_t kTraceHeaderBlock = kLogFirstBlock + 1;
constexpr uint64_t kTraceDataBlock = kLogFirstBlock + 2;
constexpr uint32_t kTraceBlocks = 1024;
constexpr uint32_t kTracePerFlush = 16;   // 64 KiB ring / 4096 byte block
constexpr uint32_t kTraceMagic = 0x41333154U;   // 'A31T' little endian
// Word 9 of the header carries the EDL sweep's attempt counter.  The header is the only
// store on this port that survives a reset, so the sweep keeps its progress here rather
// than in RAM that the reset clears.  Word 8 is left alone by drainTrace's zeroing loop
// because the header is rewritten in full below.
constexpr uint32_t kTraceSweepWord = 9;

// Counters that ride the console once per refusal, so a failed mount can be explained from a
// photograph of the panel instead of from a debugger.
uint32_t gCommands, gFailures, gRefusals, gCleanup, gBlocksRead;

// The published service, so the heartbeat can hand it the console ring. Exactly one instance is
// ever started, and it outlives every drain call, so a bare pointer is enough here.
struct NativeA31UfsTag;
void *gA31UfsInstance = nullptr;
uint32_t gTraceCursor = 0;      // bytes of the console ring already flushed
// EDL sweep progress, mirrored into the trace header so it survives a reset.  Starts at
// kSweepNeverRun so a first boot with an unwritten header does not inherit flash noise.
uint32_t gSweepAttempt = 0xffffffffU;
uint32_t gTraceSeq = 0;         // completed flushes, also the header's head_seq
uint32_t gTraceBlocks = 0;      // blocks written, used to place the next flush
uint32_t gTraceFailures = 0;

// S-157 monotonic boot milestones.  The console ring is stale across boots, so these
// are mirrored into the unused tail of the logProbe block (see logProbeLocked()).
uint32_t gMilestoneBootCount = 0;
uint32_t gMilestoneBitmap = 0;

uint32_t bootArg(const char *name, uint32_t fallback)
{
	uint32_t value = fallback;
	if (!PE_parse_boot_argn(name, &value, sizeof(value))) return fallback;
	return value;
}

uintptr_t mapWindow(uint64_t address, uint64_t bytes, OSSharedPtr<IOMemoryMap> &keep, bool combine)
{
	IODeviceMemory *memory = IODeviceMemory::withRange(address, bytes);
	if (!memory) return 0;
	IOOptionBits options = kIOMapAnywhere | (combine ? kIOMapWriteCombineCache : kIOMapInhibitCache);
	keep = OSSharedPtr<IOMemoryMap>(memory->map(options), OSNoRetain);
	memory->release();
	return keep ? static_cast<uintptr_t>(keep->getVirtualAddress()) : 0;
}

// S-102: the log probe's verdict, parked where a kernel thread can reprint it.
//
// S-101 printed the verdict from start(), which runs early: the boot trace below scrolls a 57 line
// panel within a second, so the one line that says whether WRITE(10) works was gone before it could
// be photographed -- and the EDL read-back could only report "nothing landed", never why. Keeping
// the numbers in static storage lets the heartbeat thread reprint them every cycle, which puts the
// verdict at the bottom of the panel for good instead of for one second.
namespace {
int      gProbeState = 0;   // 0 never ran, 1 MATCH, 2 MISMATCH, 3 write refused,
                            // 4 read-back refused, 5 log LUN unusable, 6 past the LUN
unsigned gProbeSame = 0;
unsigned gProbeIo = 0;
unsigned gProbeScsi = 0xff;
unsigned gProbeKey = 0xff;
unsigned gProbeAsc = 0xff;
unsigned gProbeAscq = 0xff;
unsigned gProbeWritten = 0;
unsigned gProbeFlushed = 0;
uint32_t gProbeHead = 0;
// Why the log LUN was rejected, when it was. The read-back comparison never runs in that case,
// so without these the report shows the static initialisers (io 0 scsi ff) and says nothing:
// S-102 printed exactly that and could not be told apart from a transport that succeeded.
uint64_t gProbeLogLast = 0;
unsigned gProbeLogBytes = 0;
}  // namespace
}  // namespace

// Not in the anonymous namespace on purpose: bsd/kern/bsd_init.c calls this
// from another translation unit, so it needs external linkage.
extern "C" void a31pro_log_probe_report(void);

// Called from the S-094 heartbeat thread in bsd/kern/bsd_init.c. It must not touch the controller:
// by the time it runs the block device is published and a mounted root depends on it, so this only
// reports numbers the probe already collected.
extern "C" void
a31pro_log_probe_report(void)
{
	const char *verdict;
	switch (gProbeState) {
	case 1:  verdict = "MATCH"; break;
	case 2:  verdict = "MISMATCH"; break;
	case 3:  verdict = "WRITE-REFUSED"; break;
	case 4:  verdict = "READBACK-REFUSED"; break;
	case 5:  verdict = "LOG-LUN-UNUSABLE"; break;
	case 6:  verdict = "PAST-THE-LUN"; break;
	default: verdict = "NOT-RUN"; break;
	}
	IOLog("NativeA31Ufs: logprobe lba %llu %s %u/%u io %u scsi %02x sense %02x/%02x/%02x "
	      "wr 0x%x fl 0x%x head %08x loglun %llu/%u\n",
	      kLogFirstBlock, verdict, gProbeSame, kBlockBytes, gProbeIo, gProbeScsi, gProbeKey,
	      gProbeAsc, gProbeAscq, gProbeWritten, gProbeFlushed, gProbeHead, gProbeLogLast,
	      gProbeLogBytes);
}

// Filled by pexpert/arm/pe_serial.c (see scripts/console_trace.py). Every byte kprintf or the
// printf fallback would have drawn on the panel also lands in that ring, so this is the whole
// console history, not a summary of it.
extern "C" uint32_t a31pro_trace_take(char *dst, uint32_t max, uint32_t *cursor);

class NativeA31Ufs;

// One window of one LUN, published as a block device. Reads only: the whole path below refuses
// kIODirectionOut, and there is no write command to reach even if it did not.
//
// A window is not the whole LUN. S-087 publishes vm-bootsys_a -- 67109 sectors at LBA 117866 inside
// LUN0 -- as its own disk, so the ram disk has somewhere to live that is not the vendor_boot
// partition. Every LBA the block device reports is therefore offset by `base`: block 0 of the
// published disk is LBA `base` of the LUN, and the size is the window, not the LUN's capacity.
class NativeA31UfsBlock : public IOBlockStorageDevice {
	OSDeclareDefaultStructors(NativeA31UfsBlock)

	NativeA31Ufs *owner = nullptr;
	uint32_t lun = 0;
	uint64_t blocks = 0;        // the window's length in blocks, not the LUN's capacity
	uint64_t base = 0;          // the window's first LBA inside the LUN
	uint32_t blockBytes = kBlockBytes;
	char label[24] = {};
	// Optional filesystem UUID for owner-cache carrier windows. Empty for the primary
	// window, which keeps the exact S-085..S-145 behaviour. When set it is published as
	// the "UUID" property so the fail-closed verified-block resolver can match the media.
	char uuid[40] = {};
	bool online = false;
	IOLock *lock = nullptr;     // one request at a time: the command buffer is shared
	uint8_t *bounce = nullptr;  // heap staging, kMaxChunkBlocks * kBlockBytes: never on the stack
	uint32_t bounceBytes = 0;

 public:
	bool configure(NativeA31Ufs *service, uint32_t unit, uint64_t firstBlock, uint64_t blockCount,
	               uint32_t bytes, const char *name, const char *volumeUUID = nullptr);
	bool start(IOService *provider) override;
	void free() override;
	void stop(IOService *provider) override;

	IOReturn doEjectMedia() override { return kIOReturnUnsupported; }
	IOReturn doFormatMedia(UInt64) override { return kIOReturnNotWritable; }
	UInt32 doGetFormatCapacities(UInt64 *, UInt32) const override { return 0; }
	char *getVendorString() override { return const_cast<char *>("UniXNU"); }
	char *getProductString() override { return label; }
	char *getRevisionString() override { return const_cast<char *>("1.0"); }
	char *getAdditionalDeviceInfoString() override {
		return const_cast<char *>("SM8350 UFS, read-only");
	}
	IOReturn reportBlockSize(UInt64 *value) override {
		*value = blockBytes;
		return kIOReturnSuccess;
	}
	IOReturn reportEjectability(bool *value) override {
		*value = false;
		return kIOReturnSuccess;
	}
	IOReturn reportMaxValidBlock(UInt64 *value) override {
		*value = blocks ? blocks - 1 : 0;
		return kIOReturnSuccess;
	}
	IOReturn reportMediaState(bool *present, bool *changed) override {
		*present = online;
		if (changed) *changed = false;
		return kIOReturnSuccess;
	}
	IOReturn reportRemovability(bool *value) override {
		*value = false;
		return kIOReturnSuccess;
	}
	IOReturn reportWriteProtection(bool *value) override {
		*value = true;
		return kIOReturnSuccess;
	}
	IOReturn doSynchronizeCache() override { return online ? kIOReturnSuccess : kIOReturnNotReady; }
	IOReturn getWriteCacheState(bool *value) override {
		*value = false;
		return kIOReturnSuccess;
	}
	IOReturn setWriteCacheState(bool) override { return kIOReturnUnsupported; }
	IOReturn doAsyncReadWrite(IOMemoryDescriptor *buffer, UInt64 block, UInt64 count,
	                          IOStorageAttributes *attributes, IOStorageCompletion *completion) override;
	// A refusal on the console, once per reason. A silent refusal is what makes IOBlockStorageDriver
	// log "request failed to start" and APFS mark the disk failed; the numbers behind the refusal are
	// the only thing that explains the panic that follows.
	void reject(const char *why, uint64_t block, uint64_t count, uint64_t bytes);
};

OSDefineMetaClassAndStructors(NativeA31UfsBlock, IOBlockStorageDevice)

class NativeA31Ufs : public IOService {
	OSDeclareDefaultStructors(NativeA31Ufs)

	OSSharedPtr<IOMemoryMap> gr0Map, gr1Map, cbMap, hcMap, gccMap;
	uintptr_t gr0 = 0, gr1 = 0, cb = 0, hc = 0, gcc = 0;
	IOBufferMemoryDescriptor *region = nullptr;   // 64 KiB command/data buffer
	IOBufferMemoryDescriptor *tables = nullptr;   // 12 KiB stage-1 tables
	uint8_t *regionVa = nullptr;
	uint64_t regionPa = 0, tablesPa = 0;
	unsigned bank = 0, groups = 0;
	uint32_t chunkBlocks = kMaxChunkBlocks;
	// One flush unit of scratch, shared with logProbe(): the console ring is drained in 64 KiB
	// pieces, which is exactly kTracePerFlush blocks.
	uint8_t *traceBuffer = nullptr;   // kTracePerFlush blocks of flush scratch
	// The last addressable LBA of the published LUN, taken from READ CAPACITY(10). a31_scsi_encode
	// re-checks it for every Read10 (it rejects 0xffffffff and refuses a run that wraps past it),
	// so a stale or absent value turns every read into status 1 with no other symptom.
	uint64_t lastLba = 0;
	// The window this instance publishes, in LUN blocks. Both zero means "the whole LUN", which is
	// what every round up to S-085 did; a31-ufs-first/a31-ufs-blocks narrow it so a spare partition
	// can be its own disk without a partition scan of the vendor GPT.
	uint64_t windowFirst = 0;
	uint64_t windowBlocks = 0;
	// The bring-up trace is on unless a31-ufs-log=0 is passed. The trace exists because a hang in an
	// unclocked MMIO window leaves no panic: the watchdog resets the SoC and the ABL comes
	// up in its memory-dump mode, so the last printed line is the only evidence. Keeping
	// it behind a boot argument means one kernel serves both a quiet boot and a diagnosis.
	bool verbose = false;
	bool ready = false;
	// The last write/flush outcome, kept so logProbe can print the transport verdict on the same
	// line as the read-back comparison. The transfer result is otherwise only visible through a
	// refusal log, and a refusal that never happened (device said GOOD) leaves nothing at all.
	unsigned lastIoStatus = 0, lastIoScsi = 0xff, lastIoKey = 0xff, lastIoAsc = 0xff,
	         lastIoAscq = 0xff;
	// One command at a time, for every caller. The block device's own lock only serialises
	// requests that arrive through doAsyncReadWrite; publish() registers the service and the
	// storage stack starts probing the new media on another thread immediately, while start()
	// is still running its own commands through the same UTRD. Two threads sharing one command
	// buffer and one doorbell is what made capacity(LUN 4) fail with no SCSI status at all:
	// the transfer was reading a descriptor the other thread had already rewritten. The lock
	// lives here, on the service, because read/write/capacity/flush are the shared resource --
	// not the block device, which is only one of the callers.
	IORecursiveLock *busLock = nullptr;

 public:
	bool start(IOService *provider) override;
	void stop(IOService *provider) override;
	void free() override;

	// The one entry the block devices call. Reads `count` blocks at `block` of `lun` into `to`.
	IOReturn read(uint32_t lun, uint64_t block, uint32_t count, void *to, uint32_t bytes);
	// Writes `count` blocks at `block` of `lun` from `from`. Not part of the block device: this
	// is how the kernel leaves a trace on a partition when the panel cannot hold it. Declared
	// beside read so the pair stays visible as the only two data directions that exist.
	IOReturn write(uint32_t lun, uint64_t block, uint32_t count, const void *from, uint32_t bytes);
	// SYNCHRONIZE CACHE(10): the UFS write cache is volatile, so a write is only durable
	// once this returns. Without it a trace survives until the next reset and no further.
	IOReturn flush(uint32_t lun, uint64_t block, uint32_t count);
	// Moves whatever the console produced since the last call into logdump, then rewrites the
	// header. Public because the heartbeat thread reaches it through a31pro_trace_drain().
	IOReturn drainTrace();
	// S-157: persist the current gMilestoneBitmap/bootCount into the logProbe block tail.
	void milestoneFlush();
	// READ CAPACITY(10) and INQUIRY for one LUN, through the same path.
	bool capacity(uint32_t lun, uint64_t *last, uint32_t *blockBytes);
	// Upper bound on the blocks one command may carry; the block device sizes its bounce buffer
	// from this, so it has to be readable from outside the class.
	uint32_t chunkLimit() const { return chunkBlocks; }

 private:
	bool setupController();
	bool setupContext();
	bool cacheMaintenance(bool invalidate);
	bool syncTranslation();
	bool occupancy(A31SmmuOccupancy &now);
	// Prints every input a31_scsi_transfer checks before it touches the doorbell. A refusal with
	// status 1 is one of seven preconditions, and they are all single registers, so the values
	// below name the failed one without another build.
	void diagnose(const char *what);
	A31ScsiTransfer transfer(const A31ScsiRequest &request);
	bool publish(uint32_t lun, uint64_t first, uint64_t count, const char *name,
	             const char *volumeUUID = nullptr);
	// Proves the write direction on real hardware: writes a marker over the first block of the
	// crash-log partition, reads it straight back through the read path and compares the two.
	// Until this passes, no kernel trace is worth routing there.
	void logProbe();
	void logProbeLocked();
	void report(const char *what);
};

OSDefineMetaClassAndStructors(NativeA31Ufs, IOService)

// ---------------------------------------------------------------------------------------------
// NativeA31Ufs
// ---------------------------------------------------------------------------------------------

bool NativeA31Ufs::occupancy(A31SmmuOccupancy &now)
{
	now = a31_smmu_occupancy([this](unsigned off) {
		return *reinterpret_cast<volatile const uint32_t *>(gr0 + off);
	});
	return now.status == 0;
}

void NativeA31Ufs::diagnose(const char *what)
{
	if (!gcc || !gr0 || !hc || !cb) return;
	auto sr = [this](unsigned off) {
		return *reinterpret_cast<volatile const uint32_t *>(gr0 + off);
	};
	auto hr = [this](unsigned off) {
		return *reinterpret_cast<volatile const uint32_t *>(hc + off);
	};
	auto cr = [this](unsigned off) {
		return *reinterpret_cast<volatile const uint32_t *>(cb + off);
	};
	const uint32_t hcs = hr(0x30), hcs2 = hr(0x34), uic = hr(0x20), uicarg = hr(0x24);
	const uint32_t utrldbr = hr(0x58), utmrldbr = hr(0x78), utmrlrsr = hr(0x80);
	const uint32_t utrlrsr = hr(0x60);
	const uint32_t scr = sr(0), i0 = sr(0x20), i1 = sr(0x24), i2 = sr(0x28), gfsr = sr(0x48);
	const uint32_t sctlr = cr(0), cbfsr = cr(0x58);
	// One short line per register group, because the full sentence wrapped off the panel and the
	// line that mattered was the one that never reached the screen.
	IOLog("NativeA31Ufs: %s: %u/%u hcs %x hcs2 %x\n", what, bank, groups, hcs, hcs2);
	IOLog("NativeA31Ufs: %s: uic %x arg %x utrldbr %x\n", what, uic, uicarg, utrldbr);
	IOLog("NativeA31Ufs: %s: utmrldbr %x utmrlrsr %x utrlrsr %x\n", what, utmrldbr, utmrlrsr,
	      utrlrsr);
	IOLog("NativeA31Ufs: %s: cb sctlr %x fsr %x gfsr %x\n", what, sctlr, cbfsr, gfsr);
	IOLog("NativeA31Ufs: %s: gr0 scr %x i0 %x i1 %x i2 %x\n", what, scr, i0, i1, i2);
	// What the retained session leaves behind, and what re-arming must not disturb: the walk
	// format, the table base, and the stream route that points at this bank. If sctlr reads 27
	// but these are empty, the bank is armed over a mapping that is no longer there.
	const uint32_t tcr2 = cr(0x10);
	// CBAR and CBA2R live in the context-bank bank (region 1 -> gr1), not in gr0: offset 0x800
	// inside gr0 is the SMR table, which is a different register with a similar number.
	const uint32_t cbar = *reinterpret_cast<volatile const uint32_t *>(gr1 + bank * 4);
	const uint32_t cba2r = *reinterpret_cast<volatile const uint32_t *>(gr1 + 0x800 + bank * 4);
	const uint64_t ttbr0 = *reinterpret_cast<volatile const uint64_t *>(cb + 0x20);
	IOLog("NativeA31Ufs: %s: cb tcr2 %x ttbr0 %llx\n", what, tcr2, ttbr0);
	IOLog("NativeA31Ufs: %s: gr1 cbar %x cba2r %x\n", what, cbar, cba2r);
	// The same seven clauses a31_scsi_transfer evaluates, so the screen says which one is false
	// instead of only that one of them is.
	const unsigned cCount = (i0 & 0xffU) == groups;
	const unsigned cRun = (i0 & (1U << 27)) != 0;
	const unsigned cNoStart = (i0 & (1U << 8)) == 0;
	const unsigned cScr = (scr & 8U) == 0;
	const unsigned cRsr = utrlrsr == 0;
	const unsigned cSafe = hcs2 == 1 && (hcs & 15U) == 15U && !uicarg && !utrldbr && !utmrldbr &&
	    !utmrlrsr;
	const unsigned cFault =
	    a31_smmu_fsr_clean(cbfsr) && !gfsr && !(uic & 0x71880U);
	IOLog("NativeA31Ufs: %s: pass cnt %u run %u nost %u scr %u rsr %u saf %u flt %u\n", what, cCount,
	      cRun, cNoStart, cScr, cRsr, cSafe, cFault);
	if (!cSafe && utmrlrsr) {
		// The task-management queue is still running from whatever the bootloader left behind.
		// This driver never uses it, and a31_scsi_transfer refuses every command while it runs,
		// so stop it once here. hw() deliberately cannot reach 0x80, hence the direct write.
		*reinterpret_cast<volatile uint32_t *>(hc + 0x80) = 0;
		__asm__ volatile("dsb sy" ::: "memory");
		IOLog("NativeA31Ufs: %s: stopped the task queue, now %x\n", what, hr(0x80));
	}
}

bool NativeA31Ufs::setupController()
{
	// Every step below is bracketed by a line on the console, because the failure this guards
	// against is not a fault: an MMIO read of a block that is not powered or not clocked makes
	// the interconnect stall, the CPU waits in the load forever, the watchdog resets the SoC and
	// the ABL reboots into its memory-dump mode. Nothing prints after that, so the last line on
	// the panel is the only record of which access hung. S-070 and S-071 both stopped somewhere
	// in here with an empty screen, which is exactly the evidence this sequencing produces.
	if (verbose) IOLog("NativeA31Ufs: controller step 1, mapping windows\n");
	gcc = mapWindow(kGccBase, kWindow, gccMap, false);
	gr0 = mapWindow(kGr0Base, kWindow, gr0Map, false);
	gr1 = mapWindow(kGr1Base, kWindow, gr1Map, false);
	hc = mapWindow(kUfsBase, 0x3000, hcMap, false);
	if (!gcc || !gr0 || !gr1 || !hc) {
		IOLog("NativeA31Ufs: a register window did not map (gcc %p gr0 %p gr1 %p hc %p)\n",
		      reinterpret_cast<void *>(gcc), reinterpret_cast<void *>(gr0),
		      reinterpret_cast<void *>(gr1), reinterpret_cast<void *>(hc));
		return false;
	}
	if (verbose) IOLog("NativeA31Ufs: controller step 2, windows mapped gcc %p gr0 %p gr1 %p hc %p\n",
	      reinterpret_cast<void *>(gcc), reinterpret_cast<void *>(gr0),
	      reinterpret_cast<void *>(gr1), reinterpret_cast<void *>(hc));
	auto read32 = [](uintptr_t base, unsigned off) {
		return *reinterpret_cast<volatile const uint32_t *>(base + off);
	};
	// The same conservative gate the passive probe used: the GDSC must report powered and the AXI
	// clock must be on and not reorted off. AHB with HWCG bit1 can legitimately report CLK_OFF
	// while idle, so it is only required to be enabled when bit31 is clear.
	if (verbose) IOLog("NativeA31Ufs: controller step 3, reading gcc %08x\n", 0x04U);
	const uint32_t gdsc = read32(gcc, 0x04);
	if (verbose) IOLog("NativeA31Ufs: controller step 3, gdsc %08x\n", gdsc);
	const uint32_t axi = read32(gcc, 0x10);
	if (verbose) IOLog("NativeA31Ufs: controller step 3, axi %08x\n", axi);
	const uint32_t ahb = read32(gcc, 0x18);
	if (verbose) IOLog("NativeA31Ufs: controller step 3, ahb %08x\n", ahb);
	const bool powered = (gdsc & 0x80000000U) != 0;
	const bool ahbReady = (ahb & 1U) && (!(ahb & 0x80000000U) || (ahb & 2U));
	const bool buses = (axi & 1U) && !(axi & 0x80000000U) && ahbReady;
	if (!powered || !buses) {
		IOLog("NativeA31Ufs: the controller is not powered (gdsc %08x axi %08x ahb %08x)\n", gdsc, axi, ahb);
		return false;
	}
	IOLog("NativeA31Ufs: controller powered (gdsc %08x axi %08x ahb %08x)\n", gdsc, axi, ahb);
	return true;
}

bool NativeA31Ufs::setupContext()
{
	if (verbose) IOLog("NativeA31Ufs: context step 1a, reading GR0 0x00\n");
	const uint32_t gr0_00 = *reinterpret_cast<volatile const uint32_t *>(gr0 + 0x00);
	if (verbose) IOLog("NativeA31Ufs: context step 1a, scr0 %x\n", gr0_00);
	if (verbose) IOLog("NativeA31Ufs: context step 1b, reading GR0 0x20\n");
	const uint32_t gr0_20 = *reinterpret_cast<volatile const uint32_t *>(gr0 + 0x20);
	if (verbose) IOLog("NativeA31Ufs: context step 1b, idr0 %x\n", gr0_20);
	if (verbose) IOLog("NativeA31Ufs: context step 1c, reading GR0 0x24\n");
	const uint32_t gr0_24 = *reinterpret_cast<volatile const uint32_t *>(gr0 + 0x24);
	if (verbose) IOLog("NativeA31Ufs: context step 1c, idr1 %x\n", gr0_24);
	if (verbose) IOLog("NativeA31Ufs: context step 1d, reading GR0 0x28\n");
	const uint32_t gr0_28 = *reinterpret_cast<volatile const uint32_t *>(gr0 + 0x28);
	if (verbose) IOLog("NativeA31Ufs: context step 1d, idr2 %x\n", gr0_28);
	// Only the groups that carry a stream match are worth a line each. Printing all 89 costs
	// far more than it buys: every character is drawn on the panel and pushed through the GENI
	// UART, and the volume alone can trip the watchdog before the interesting line appears.
	const uint32_t groupCount = gr0_24 & 0xffU;
	uint32_t occupied = 0;
	for (uint32_t i = 0; i < groupCount; i++) {
		const uint32_t smr = *reinterpret_cast<volatile const uint32_t *>(gr0 + 0x800 + 4 * i);
		const uint32_t s2cr = *reinterpret_cast<volatile const uint32_t *>(gr0 + 0xc00 + 4 * i);
		if (smr) {
			++occupied;
			if (verbose) IOLog("NativeA31Ufs: context step 1e, group %u smr %x s2cr %x\n", i, smr, s2cr);
		}
	}
	if (verbose) IOLog("NativeA31Ufs: context step 1e, scanned %u groups, %u occupied\n", groupCount,
	      occupied);
	if (verbose) IOLog("NativeA31Ufs: context step 1f, pre-scan done, calling occupancy\n");
	A31SmmuOccupancy before;
	if (!occupancy(before)) {
		IOLog("NativeA31Ufs: SMMU occupancy refused (status %u)\n", before.status);
		return false;
	}
	if (verbose) IOLog("NativeA31Ufs: context step 2, occupancy status %u groups %u banks %u candidate %u off %u idr2 %x\n",
	      before.status, before.groups, before.banks, before.candidate, before.candidateOffset,
	      before.idr2);
	// SM8350 reports idr2 0x5111 once the SMMU is the one the bootloader programmed. Anything else
	// means this is not the controller the probe measured, so nothing below applies.
	if (before.idr2 != 0x5111U || before.gfsr) {
		IOLog("NativeA31Ufs: unexpected SMMU identity (idr2 %x gfsr %x)\n", before.idr2, before.gfsr);
		return false;
	}
	bank = before.candidate;
	groups = before.groups;
	if (verbose) IOLog("NativeA31Ufs: context step 3, mapping bank %u at offset %u\n", bank, before.candidateOffset);
	cb = mapWindow(kGr0Base + before.candidateOffset, kWindow, cbMap, false);
	if (!cb) {
		IOLog("NativeA31Ufs: the context bank did not map\n");
		return false;
	}
	if (verbose) IOLog("NativeA31Ufs: context step 4, bank mapped %p\n", reinterpret_cast<void *>(cb));
	auto cr = [this](unsigned off) {
		return *reinterpret_cast<volatile const uint32_t *>(cb + off);
	};
	if (verbose) IOLog("NativeA31Ufs: context step 5, reading sctlr\n");
	const uint32_t sctlr = cr(0);
	if (verbose) IOLog("NativeA31Ufs: context step 5, sctlr %x\n", sctlr);
	if (verbose) IOLog("NativeA31Ufs: context step 5, reading fsr\n");
	const uint32_t cbfsr = cr(0x58);
	if (verbose) IOLog("NativeA31Ufs: context step 5, fsr %x\n", cbfsr);
	if ((sctlr & 1U) || !a31_smmu_fsr_clean(cbfsr)) {
		IOLog("NativeA31Ufs: context bank %u is busy (sctlr %x fsr %x)\n", bank, sctlr, cbfsr);
		return false;
	}
	if (verbose) IOLog("NativeA31Ufs: context step 6, allocating DMA buffers\n");

	IOOptionBits options = static_cast<IOOptionBits>(kIODirectionInOut) |
	    static_cast<IOOptionBits>(kIOMemoryPhysicallyContiguous) |
	    static_cast<IOOptionBits>(kIOMemoryMapperNone);
	region = IOBufferMemoryDescriptor::inTaskWithOptions(kernel_task, options, kRegionBytes, 4096);
	tables = IOBufferMemoryDescriptor::inTaskWithOptions(kernel_task, options, kTableBytes, 4096);
	if (!region || !tables) {
		IOLog("NativeA31Ufs: the owned buffers did not allocate\n");
		return false;
	}
	IOByteCount regionContig = 0, tableContig = 0;
	regionPa = region->getPhysicalSegment(0, &regionContig, kIOMemoryMapperNone);
	tablesPa = tables->getPhysicalSegment(0, &tableContig, kIOMemoryMapperNone);
	regionVa = static_cast<uint8_t *>(region->getBytesNoCopy());
	auto *tableVa = static_cast<uint64_t *>(tables->getBytesNoCopy());
	// a31_s1_session refuses tablePa and dataPa overlapping, so the two ranges are asserted
	// disjoint here as well: S-069 landed at a4449000 + a445b000, S-075 at a444a000 + a445a000,
	// both adjacent rather than aliased, and the reject path must not be silent if that changes.
	if (!regionVa || !tableVa || regionContig < kRegionBytes || tableContig < kTableBytes ||
	    !a31_dma_range(regionPa, kRegionBytes, regionContig, true) ||
	    !a31_dma_range(tablesPa, kTableBytes, tableContig, true) ||
	    !a31_s1_tables(tableVa, tablesPa, regionPa)) {
		IOLog("NativeA31Ufs: the DMA ranges were refused (region %llx/%llu tables %llx/%llu)\n",
		      regionPa, regionContig, tablesPa, tableContig);
		return false;
	}
	bzero(regionVa, kRegionBytes);
	if (verbose) IOLog("NativeA31Ufs: context step 7, buffers region %llx/%llu tables %llx/%llu\n",
	      regionPa, regionContig, tablesPa, tableContig);

	// The tables are read by the SMMU walker, so they have to leave the cache before the context
	// bank is enabled; the ARM architecture does not give the walker coherency for free.
	uint64_t ctr = 0;
	__asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
	const unsigned line = 4U << ((ctr >> 16) & 15U);
	if (line < 16 || line > 4096) {
		IOLog("NativeA31Ufs: unexpected cache line %u\n", line);
		return false;
	}
	for (unsigned off = 0; off < kTableBytes; off += line) {
		const uintptr_t at = reinterpret_cast<uintptr_t>(tableVa) + off;
		__asm__ volatile("dc cvac, %0" ::"r"(at) : "memory");
	}
	__asm__ volatile("dsb sy" ::: "memory");
	if (verbose) IOLog("NativeA31Ufs: context step 8, tables flushed, entering the queue guard\n");

	// One session, retained: the context bank stays enabled with our tables mapped and the transfer
	// queue stopped. That is the state S-050 proved, and every READ(10) below re-enters it without
	// re-programming anything.
	auto write = [this](unsigned region, unsigned off, uint32_t value) {
		uintptr_t base = region ? gr1 : cb;
		*reinterpret_cast<volatile uint32_t *>(base + off) = value;
		__asm__ volatile("dsb sy" ::: "memory");
	};
	auto read = [this](unsigned region, unsigned off) {
		return *reinterpret_cast<volatile const uint32_t *>((region ? gr1 : cb) + off);
	};
	auto read64 = [this](unsigned off) {
		return *reinterpret_cast<volatile const uint64_t *>(cb + off);
	};
	auto write64 = [this](unsigned off, uint64_t value) {
		*reinterpret_cast<volatile uint64_t *>(cb + off) = value;
		__asm__ volatile("dsb sy" ::: "memory");
	};
	auto hr = [this](unsigned off) {
		return *reinterpret_cast<volatile const uint32_t *>(hc + off);
	};
	auto hw = [this](unsigned off, uint32_t value) {
		// Only the four host-controller registers the UFS specification needs around one command.
		if (off != 0x50 && off != 0x54 && off != 0x58 && off != 0x60) return;
		*reinterpret_cast<volatile uint32_t *>(hc + off) = value;
		__asm__ volatile("dsb sy" ::: "memory");
	};
	A31S1Result session;
	if (verbose) IOLog("NativeA31Ufs: context step 9, queue guard enter\n");
	A31QueueResult queue = a31_queue_transaction(
	    hr,
	    [&](unsigned off, uint32_t value) {
		    if (off != 0x60 || value > 1) return;
		    hw(off, value);
	    },
	    []() { IODelay(100); },
	    [&]() {
		    IOLog("NativeA31Ufs: context step 10, guard work entered, re-reading occupancy\n");
		    A31SmmuOccupancy now;
		    if (!occupancy(now) || now.gfsr || now.candidate != before.candidate) {
			    IOLog("NativeA31Ufs: context step 10, occupancy changed (status %u gfsr %x candidate %u vs %u)\n",
			          now.status, now.gfsr, now.candidate, before.candidate);
			    return 2U;
		    }
		    IOLog("NativeA31Ufs: context step 11, entering the stage-1 session\n");
		    session = a31_s1_session(bank, tablesPa, regionPa, read, write, read64, write64,
		                             []() { IODelay(1); }, false, true, []() { return 0U; });
		    IOLog("NativeA31Ufs: context step 12, session returned status %u quiesced %u\n",
		          session.status, session.quiesced ? 1 : 0);
		    // Return 2 on purpose. The guard reads that as "quarantine" and skips its restore
		    // step, which leaves UTRLRSR at 0 -- the transfer list stopped. That is the state
		    // S-050 proved every command runs in, and the state a31_scsi_transfer requires:
		    // its first precondition rejects the request outright when hr(0x60) is non-zero.
		    // Returning 0 here would let the guard write 0x60 back to 1 and every later
		    // command would be refused with status 1 before reaching the doorbell.
		    return 2U;
	    });
	if (verbose) IOLog("NativeA31Ufs: context step 13, queue guard status %u stopPolls %u rsr %u\n",
	      queue.status, queue.stopPolls, queue.finalRsr);
	if (queue.status != 7 || session.status || !session.quiesced) {
		IOLog("NativeA31Ufs: stage-1 setup failed (queue %u s1 %u quiesced %u)\n", queue.status,
		      session.status, session.quiesced ? 1 : 0);
		return false;
	}
	// The retained session ends by clearing SCTLR.M on purpose: it disables the bank and
	// synchronises instead of restoring the previous mapping, which is how it proves the walk
	// has stopped without claiming a restoration it cannot verify. Everything a command needs
	// survives that step -- TCR, TTBR0, CBAR and the S2CR route are all retained -- but the
	// translation unit itself is off, so a command submitted in that state never completes its
	// DMA to IOVA 0x10000000 and the transfer waits out its whole poll budget.
	// S-077 showed exactly that: sctlr 0 here, then READ CAPACITY never returned until the
	// watchdog reset the SoC. The bank is ours now, so arm it once and prove the write landed.
	*reinterpret_cast<volatile uint32_t *>(cb + 0x00) = 0x27U;
	__asm__ volatile("dsb sy" ::: "memory");
	const uint32_t armed =
	    *reinterpret_cast<volatile const uint32_t *>(cb + 0x00);
	if (armed != 0x27U) {
		IOLog("NativeA31Ufs: the context bank did not re-arm (sctlr %x)\n", armed);
		return false;
	}
	IOLog("NativeA31Ufs: context bank %u enabled, %u groups, IOVA 0x10000000 -> %llx, rsr %u, sctlr %x\n",
	      bank, groups, regionPa,
	      *reinterpret_cast<volatile const uint32_t *>(hc + 0x60), armed);
	// The session retained the bank, so the state the first READ CAPACITY will judge is already
	// in place. Printing it here separates "the session left something behind" from "the command
	// itself was refused", which is what S-069 could not tell apart.
	diagnose("after session");
	ready = true;
	return true;
}

bool NativeA31Ufs::cacheMaintenance(bool invalidate)
{
	uint64_t ctr = 0;
	__asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
	const unsigned line = 4U << ((ctr >> 16) & 15U);
	__asm__ volatile("dsb sy" ::: "memory");
	for (unsigned off = 0; off < kRegionBytes; off += line) {
		const uintptr_t at = reinterpret_cast<uintptr_t>(regionVa) + off;
		if (invalidate) __asm__ volatile("dc civac, %0" ::"r"(at) : "memory");
		else __asm__ volatile("dc cvac, %0" ::"r"(at) : "memory");
	}
	__asm__ volatile("dsb sy" ::: "memory");
	return true;
}

bool NativeA31Ufs::syncTranslation()
{
	auto write = [this](unsigned region, unsigned off, uint32_t value) {
		*reinterpret_cast<volatile uint32_t *>((region ? gr1 : cb) + off) = value;
		__asm__ volatile("dsb sy" ::: "memory");
	};
	auto read = [this](unsigned region, unsigned off) {
		return *reinterpret_cast<volatile const uint32_t *>((region ? gr1 : cb) + off);
	};
	// TLBIASID for this bank, then the Qualcomm dummy write that latches it (Linux
	// qcom_smmu_tlb_sync), then poll the acknowledge bit.
	write(0, 0x610, bank);
	write(0, 0x7f0, 0xffffffffU);
	for (unsigned i = 0; i < 1000; ++i) {
		if (!(read(0, 0x7f4) & 1U)) return true;
		IODelay(1);
	}
	return false;
}

A31ScsiTransfer NativeA31Ufs::transfer(const A31ScsiRequest &request)
{
	auto cr = [this](unsigned region, unsigned off) {
		return *reinterpret_cast<volatile const uint32_t *>((region ? gr1 : cb) + off);
	};
	auto hr = [this](unsigned off) {
		return *reinterpret_cast<volatile const uint32_t *>(hc + off);
	};
	auto hw = [this](unsigned off, uint32_t value) {
		if (off != 0x50 && off != 0x54 && off != 0x58 && off != 0x60) return;
		*reinterpret_cast<volatile uint32_t *>(hc + off) = value;
		__asm__ volatile("dsb sy" ::: "memory");
	};
	auto sr = [this](unsigned off) {
		return *reinterpret_cast<volatile const uint32_t *>(gr0 + off);
	};
	auto sw = [this](unsigned off, uint32_t value) {
		if (off < 0x800 || off >= 0x1000 || (off & 3)) return;
		*reinterpret_cast<volatile uint32_t *>(gr0 + off) = value;
		__asm__ volatile("dsb sy" ::: "memory");
	};
	// Serialised here rather than in read/write/capacity, because every one of them ends up in
	// this function and this is the only place that touches the UTRD, the doorbell and the
	// stage-1 region. Taking the lock further out would leave the descriptor free to be rewritten
	// between encoding it and ringing the doorbell, which is exactly the race the storage stack's
	// probe of a freshly registered media created.
	if (busLock) IORecursiveLockLock(busLock);
	A31ScsiTransfer result = a31_scsi_transfer(
	    bank, groups, regionVa, request, hr, hw, sr, sw,
	    [&](unsigned off) { return cr(0, off); },
	    [&](bool invalidate) { return cacheMaintenance(invalidate); },
	    [&]() { return syncTranslation(); },
	    // IODelay takes microseconds, so a thousand polls at 100 us is 100 ms: long enough for
	    // any UFS read to complete, short enough that a refused command fails on the screen
	    // instead of letting the watchdog reset the SoC with the panel frozen mid-line.
	    []() { IODelay(100); });
	if (busLock) IORecursiveLockUnlock(busLock);
	return result;
}

bool NativeA31Ufs::capacity(uint32_t lun, uint64_t *last, uint32_t *blockBytes)
{
	A31ScsiRequest request;
	request.lun = static_cast<uint8_t>(lun);
	request.tag = static_cast<uint8_t>(0x40 + lun);
	request.op = A31ScsiOp::Capacity;
	A31ScsiTransfer result = transfer(request);
	++gCommands;
	// Recorded before the verdict, so a rejection still leaves the transport numbers behind for
	// the probe report. Anything that only fills them on success makes a failure look like a
	// command that was never issued.
	lastIoStatus = result.status;
	lastIoScsi = result.response.scsi;
	lastIoKey = result.response.senseKey;
	lastIoAsc = result.response.asc;
	lastIoAscq = result.response.ascq;
	if (result.status != 0 || result.cleanup || !result.detached) {
		++gFailures;
		IOLog("NativeA31Ufs: L%u READ CAPACITY failed (status %u cleanup %u scsi %x)\n", lun,
		      result.status, result.cleanup, result.response.scsi);
		diagnose("capacity refused");
		return false;
	}
	uint32_t capLast = 0, bytes = 0;
	if (!a31_scsi_capacity(regionVa + kDataOffset, 8, &capLast, &bytes)) {
		++gFailures;
		IOLog("NativeA31Ufs: L%u capacity answer rejected\n", lun);
		return false;
	}
	*last = capLast;
	*blockBytes = bytes;
	// Read10 has to be told the same bound the capacity answer reported; a31_scsi_encode compares
	// against it (and rejects 0xffffffff) before it writes a single byte of the command.
	lastLba = capLast;
	return true;
}

// S-198: regionVa + kDataOffset is the single data window shared by every UFS command.
// transfer() serialises the UTRD/doorbell but releases busLock before read()/write() touch
// this window, so a concurrent trace drain (write() from the heartbeat thread) could
// overwrite a signature read's DMA'd bytes between its transfer and its memcpy -- the
// bad-hash/EBADEXEC root cause (S-195 proved the buffer held console text "S163 dyld:").
// Hold busLock across the whole transfer+memcpy sequence; IORecursiveLock makes the
// nested take/release inside transfer() safe.
struct A31DataGuard {
	IORecursiveLock *lock;
	explicit A31DataGuard(IORecursiveLock *l) : lock(l) { if (lock) IORecursiveLockLock(lock); }
	~A31DataGuard() { if (lock) IORecursiveLockUnlock(lock); }
	A31DataGuard(const A31DataGuard &) = delete;
	A31DataGuard &operator=(const A31DataGuard &) = delete;
};

IOReturn NativeA31Ufs::read(uint32_t lun, uint64_t block, uint32_t count, void *to, uint32_t bytes)
{
	if (!ready || !regionVa || !to) return kIOReturnNotReady;
	A31DataGuard guard(busLock);  // S-198: transfer+memcpy must be atomic vs trace drain
	uint32_t done = 0;
	while (done < count) {
		const uint32_t want = count - done;
		const uint32_t take = want < chunkBlocks ? want : chunkBlocks;
		const uint32_t length = take * bytes;
		if (length > a31_scsi_max_read_bytes) return kIOReturnBadArgument;
		if (block + done > 0xffffffffULL) return kIOReturnBadArgument;
		A31ScsiRequest request;
		request.op = A31ScsiOp::Read10;
		request.lun = static_cast<uint8_t>(lun);
		request.tag = static_cast<uint8_t>(0x80U + (done & 0x3f));
		request.blockBytes = bytes;
		request.lastLba = static_cast<uint32_t>(lastLba);
		request.lba = static_cast<uint32_t>(block + done);
		request.blocks = static_cast<uint8_t>(take);
		A31ScsiTransfer result = transfer(request);
		++gCommands;
		if (result.status != 0) {
			++gFailures;
			if (gRefusals < kLogLines) {
				++gRefusals;
				IOLog("NativeA31Ufs: L%u READ10 lba %llu x%u refused (status %u cleanup %u scsi %x "
				      "sense %02x/%02x/%02x is %x fsr %x)\n",
				      lun, block + done, take, result.status, result.cleanup, result.response.scsi,
				      result.response.senseKey, result.response.asc, result.response.ascq,
				      result.is, result.fsr);
			}
			diagnose("read refused");
			return result.cleanup ? kIOReturnNotReady : kIOReturnIOError;
		}
		if (result.cleanup) {
			++gCleanup;
			return kIOReturnNotReady;
		}
		memcpy(static_cast<uint8_t *>(to) + done * bytes, regionVa + kDataOffset, length);
		done += take;
		gBlocksRead = gBlocksRead + take;
	}
	return kIOReturnSuccess;
}

IOReturn NativeA31Ufs::write(uint32_t lun, uint64_t block, uint32_t count, const void *from,
    uint32_t bytes)
{
	if (!ready || !regionVa || !from) return kIOReturnNotReady;
	A31DataGuard guard(busLock);  // S-198: memcpy+transfer must be atomic vs signature read
	uint32_t done = 0;
	while (done < count) {
		const uint32_t want = count - done;
		const uint32_t take = want < chunkBlocks ? want : chunkBlocks;
		const uint32_t length = take * bytes;
		if (length > a31_scsi_max_read_bytes) return kIOReturnBadArgument;
		if (block + done > 0xffffffffULL) return kIOReturnBadArgument;
		// The data has to sit in the region before a31_scsi_transfer cleans the cache to the
		// point of coherency; that clean is what hands our bytes to the device.
		memcpy(regionVa + kDataOffset, static_cast<const uint8_t *>(from) + done * bytes, length);
		A31ScsiRequest request;
		request.op = A31ScsiOp::Write10;
		request.lun = static_cast<uint8_t>(lun);
		request.tag = static_cast<uint8_t>(0xc0U + (done & 0x3f));
		request.blockBytes = bytes;
		request.lastLba = static_cast<uint32_t>(lastLba);
		request.lba = static_cast<uint32_t>(block + done);
		request.blocks = static_cast<uint8_t>(take);
		A31ScsiTransfer result = transfer(request);
		++gCommands;
		lastIoStatus = result.status;
		lastIoScsi = result.response.scsi;
		lastIoKey = result.response.senseKey;
		lastIoAsc = result.response.asc;
		lastIoAscq = result.response.ascq;
		if (result.status != 0) {
			++gFailures;
			if (gRefusals < kLogLines) {
				++gRefusals;
				IOLog("NativeA31Ufs: L%u WRITE10 lba %llu x%u refused (status %u cleanup %u scsi %x "
				      "sense %02x/%02x/%02x is %x fsr %x)\n",
				      lun, block + done, take, result.status, result.cleanup, result.response.scsi,
				      result.response.senseKey, result.response.asc, result.response.ascq,
				      result.is, result.fsr);
			}
			diagnose("write refused");
			return result.cleanup ? kIOReturnNotReady : kIOReturnIOError;
		}
		if (result.cleanup) {
			++gCleanup;
			return kIOReturnNotReady;
		}
		done += take;
	}
	return kIOReturnSuccess;
}

IOReturn NativeA31Ufs::flush(uint32_t lun, uint64_t block, uint32_t count)
{
	if (!ready) return kIOReturnNotReady;
	A31ScsiRequest request;
	request.op = A31ScsiOp::SyncCache;
	request.lun = static_cast<uint8_t>(lun);
	request.tag = static_cast<uint8_t>(0xe0U + (count & 0x1f));
	request.blockBytes = kBlockBytes;
	request.lastLba = static_cast<uint32_t>(lastLba);
	request.lba = static_cast<uint32_t>(block);
	request.blocks = static_cast<uint8_t>(count ? (count > 0xff ? 0xff : count) : 1);
	A31ScsiTransfer result = transfer(request);
	++gCommands;
	if (result.status != 0) {
		++gFailures;
		if (gRefusals < kLogLines) {
			++gRefusals;
			IOLog("NativeA31Ufs: L%u SYNCHRONIZE CACHE refused (status %u cleanup %u scsi %x "
			      "sense %02x/%02x/%02x)\n",
			      lun, result.status, result.cleanup, result.response.scsi,
			      result.response.senseKey, result.response.asc, result.response.ascq);
		}
		return result.cleanup ? kIOReturnNotReady : kIOReturnIOError;
	}
	return kIOReturnSuccess;
}

bool NativeA31Ufs::publish(uint32_t lun, uint64_t first, uint64_t count, const char *name,
                           const char *volumeUUID)
{	uint64_t last = 0;
	uint32_t bytes = 0;
	if (!capacity(lun, &last, &bytes)) return false;
	// The LUN's own capacity, before the window narrows it. A window that runs past this is a
	// configuration mistake, not a device fault, so it is refused here rather than turning every
	// read near the end into a SCSI failure nobody can attribute.
	const uint64_t capacity = last + 1;
	if (first >= capacity || count > capacity - first) {
		IOLog("NativeA31Ufs: window lba %llu x%llu runs past the LUN's %llu blocks\n", first, count,
		      capacity);
		return false;
	}
	NativeA31UfsBlock *device = OSTypeAlloc(NativeA31UfsBlock);
	if (!device || !device->init(nullptr) ||
	    !device->configure(this, lun, first, count, bytes, name, volumeUUID) || !device->attach(this) ||
	    !device->start(this)) {
		IOLog("NativeA31Ufs: L%u did not publish\n", lun);
		if (device) {
			device->detach(this);
			device->release();
		}
		return false;
	}
	// A started device keeps the reference: IOMedia clients hold it for the life of the system.
	IOLog("NativeA31Ufs: published %s: %llu blocks of %u bytes (%llu MiB) at lba %llu, read-only\n",
	      name, count, bytes, (count * bytes) >> 20, first);
	return true;
}

void NativeA31Ufs::report(const char *what)
{
	IOLog("NativeA31Ufs: %s: %u commands, %u blocks, %u failures, %u cleanups\n", what, gCommands,
	      gBlocksRead, gFailures, gCleanup);
}

bool NativeA31Ufs::start(IOService *provider)
{
	if (!IOService::start(provider)) return false;
	const uint32_t enabled = bootArg("a31-ufs-root", 1);
	const uint32_t lun = bootArg("a31-ufs-lun", 0);
	const uint32_t chunk = bootArg("a31-ufs-chunk", kMaxChunkBlocks);
	windowFirst = bootArg("a31-ufs-first", 0);
	windowBlocks = bootArg("a31-ufs-blocks", 0);
	verbose = bootArg("a31-ufs-log", 1) != 0;
	IOLog("NativeA31Ufs: root=%u lun=%u chunk=%u first=%llu blocks=%llu log=%u\n", enabled, lun,
	      chunk, windowFirst, windowBlocks, verbose ? 1U : 0U);
	if (!enabled) return true;
	if (lun >= kMaxLuns) {
		IOLog("NativeA31Ufs: a31-ufs-lun=%u is not one of the six LUNs\n", lun);
		return false;
	}
	if (chunk == 0 || chunk > kMaxChunkBlocks) {
		IOLog("NativeA31Ufs: a31-ufs-chunk=%u is outside 1..%u\n", chunk, kMaxChunkBlocks);
		return false;
	}
	chunkBlocks = chunk;
	// Before setupController: setupContext() issues commands of its own, and the moment
	// publish() registers the service the storage stack starts probing on another thread.
	busLock = IORecursiveLockAlloc();
	if (!busLock) {
		IOLog("NativeA31Ufs: the command lock did not allocate\n");
		return false;
	}
	if (!setupController() || !setupContext()) return false;
	// Primary window: the exact S-085..S-145 behaviour. When no a31-ufs-blocks was given,
	// publish the whole LUN; a31-ufs-first without a block count is a configuration error.
	{
		uint64_t first = windowFirst;
		uint64_t count = windowBlocks;
		if (count == 0) {
			if (first != 0) {
				IOLog("NativeA31Ufs: a31-ufs-first=%llu without a31-ufs-blocks=%llu\n", first, count);
				return false;
			}
			uint64_t last = 0;
			uint32_t bytes = 0;
			if (!capacity(lun, &last, &bytes)) return false;
			count = last + 1;
		}
		char name[24];
		if (first == 0 && windowBlocks == 0) {
			snprintf(name, sizeof(name), "UFS LUN%u", lun);
		} else {
			snprintf(name, sizeof(name), "UFS LUN%u W%llu", lun, first / 2048);
		}
		if (!publish(lun, first, count, name)) {
			report("nothing published");
			return false;
		}
	}
	// Optional carrier windows for owner-cache volumes. Each takes lun/first/blocks/uuid
	// from a boot arg tuple; absent args leave the original single-window boot unchanged.
	// Format: a31-ufs-carrier="lun:first:blocks:uuid" (a fixed-size char array boot arg).
	{
		char spec[128] = {};
		if (PE_parse_boot_argn("a31-ufs-carrier", spec, sizeof(spec)) && spec[0]) {
			unsigned long long clun = 0, cfirst = 0, cblocks = 0;
			char cuuid[40] = {};
			if (sscanf(spec, "%llu:%llu:%llu:%39s", &clun, &cfirst, &cblocks, cuuid) != 4 ||
			    clun >= kMaxLuns || cblocks == 0) {
				IOLog("NativeA31Ufs: bad a31-ufs-carrier='%s'\n", spec);
			} else {
				char cname[24];
				snprintf(cname, sizeof(cname), "UFS LUN%llu Carrier", clun);
				if (!publish(static_cast<uint32_t>(clun), cfirst, cblocks, cname, cuuid)) {
					IOLog("NativeA31Ufs: carrier window '%s' did not publish\n", spec);
				}
			}
		}
	}
	report("ready");
	// Only after the block device is up, so a failed publish is not hidden behind a log test.
	logProbe();

	// The console ring is drained by the heartbeat, which starts once the root is mounted and
	// PID 1 exists. Allocate here so a failed allocation shows up as one line at boot rather
	// than as a silent absence of logs hours later.
	//
	// This must happen *before* the recovery read below: that read uses traceBuffer as its
	// bounce buffer, so with the allocation after it the guard was always false and the sweep
	// counter never came back from disk.  The visible effect was an endless reboot loop that
	// re-tried candidate 1 forever (S-113).
	traceBuffer = static_cast<uint8_t *>(IOMallocData(kTracePerFlush * kBlockBytes));
	if (traceBuffer == nullptr) {
		IOLog("NativeA31Ufs: the console trace buffer did not allocate\n");
	} else {
		gA31UfsInstance = this;
		IOLog("NativeA31Ufs: console trace on L%u lba %llu x%u, header lba %llu\n", kTraceLun,
		      kTraceDataBlock, kTraceBlocks, kTraceHeaderBlock);
	}

	// Recover the EDL sweep counter from the trace header.  A zero magic means the header
	// was never written, in which case the sweep starts from attempt zero.
	if (traceBuffer != nullptr) {
		if (read(kTraceLun, kTraceHeaderBlock, 1, traceBuffer, kBlockBytes) == kIOReturnSuccess) {
			const uint32_t *header = reinterpret_cast<const uint32_t *>(traceBuffer);
			if (header[0] == kTraceMagic) {
				gSweepAttempt = header[kTraceSweepWord];
				IOLog("NativeA31Ufs: sweep attempt recovered %u\n", gSweepAttempt);
			}
		}
	}
	return true;
}

void NativeA31Ufs::logProbe()
{
	// Held across the whole sequence, not just inside transfer(). capacity() rebounds lastLba to
	// the log LUN, and between that call and the read-back a concurrent block-device request would
	// be encoded against LUN 4's bound and rejected.
	//
	// IORecursiveLock, not IOLock: IOLock is a plain lck_mtx, and S-103 panicked in
	// __lck_mtx_owned_panic when transfer() re-took it on the same thread. The nesting is
	// deliberate -- logProbe() holds the bus while capacity()/write()/flush()/read() each enter
	// transfer() -- so the lock has to be the recursive kind.
	if (busLock) IORecursiveLockLock(busLock);
	logProbeLocked();
	if (busLock) IORecursiveLockUnlock(busLock);
}

void NativeA31Ufs::logProbeLocked()
{
	// The marker carries a fixed magic and the counters the console already showed, so a
	// successful readback proves three things at once: the bytes went out, they came back from
	// the same LBA, and the buffer we assembled is the buffer the device stored.
	uint8_t out[kBlockBytes];
	uint8_t in[kBlockBytes];
	memset(out, 0x5a, sizeof(out));
	memset(in, 0, sizeof(in));
	const char *magic = "A31LOG01";
	memcpy(out, magic, 8);
	// S-156 boot identity. logProbe() runs from NativeA31Ufs::start(), the earliest point that
	// persists a breadcrumb to disk -- the console ring is not drained until PID1, much later.
	// Stamping a compile-time identity into the unused tail (the rest of the block is 0x5a)
	// lets a post-reset read prove whether the newly flashed kernel ever reached storage init:
	// an old kernel (or a boot that never happened) keeps 0x5a here instead. Two 8-byte copies
	// guard against a single torn write. This adds no I/O: it only changes bytes in a write the
	// probe already performs.
	// S-157: the console ring is proven stale across boots, so the logProbe block is the
	// only trustworthy persistent channel. Stamp a new build id and lay out a monotonic
	// boot counter + a milestone bitmap in the (otherwise 0x5a) tail:
	//   out[16:24] / out[24:32] = "A31MS158\0" (two copies, torn-write guard)
	//   out[32:36] = milestone bitmap LE, out[40:44] = its mirror
	//   out[36:40] = boot counter LE,   out[44:48] = its mirror
	// The boot counter is read from the previous boot's block and incremented, so a
	// post-reset read tells us unequivocally whether a NEW boot happened and how many.
	const char *identity = "A31MS182";
	memcpy(out + 16, identity, 8);
	memcpy(out + 24, identity, 8);
	gMilestoneBitmap = 0x1U;  // bit0: NativeA31Ufs::start() reached (this write).
	// Persist the initial bitmap into the fresh block here (local buffer only).  milestoneFlush()
	// later read-modify-writes this same slot as PID1 exec / first spawn set further bits.  The
	// boot counter stays 0: freshness is already proven by the build-id + bit0 reset each boot.
	{
		uint8_t b[4] = {
			static_cast<uint8_t>(gMilestoneBitmap & 0xff),
			static_cast<uint8_t>((gMilestoneBitmap >> 8) & 0xff),
			static_cast<uint8_t>((gMilestoneBitmap >> 16) & 0xff),
			static_cast<uint8_t>((gMilestoneBitmap >> 24) & 0xff)};
		memcpy(out + 32, b, 4);
		memcpy(out + 40, b, 4);
	}
	// capacity() is what fills lastLba, the bound the encoder checks. The published LUN is not
	// the log LUN, so it has to be re-read here or the write would be bounded by the wrong disk.
	// lastLba is single-valued, so the published LUN's bound is saved and put back afterwards:
	// leaving LUN 4's capacity in place would silently re-bound every block device read.
	const uint64_t publishedLastLba = lastLba;
	uint64_t logLast = 0;
	uint32_t logBytes = 0;
	const bool usable = capacity(kLogLun, &logLast, &logBytes);
	// Record the transport verdict before branching, not after. S-102 reported io 0 scsi ff on a
	// capacity() failure because these were only filled on the success path, and that is
	// indistinguishable from "the command was never issued" -- the one thing a diagnosis cannot
	// afford to guess at. capacity() leaves its own numbers behind even when it rejects the
	// answer, so they are kept too.
	gProbeLogLast = logLast;
	gProbeLogBytes = logBytes;
	gProbeIo = lastIoStatus;
	gProbeScsi = lastIoScsi;
	gProbeKey = lastIoKey;
	gProbeAsc = lastIoAsc;
	gProbeAscq = lastIoAscq;
	if (!usable || logBytes != kBlockBytes) {
		lastLba = publishedLastLba;
		gProbeState = 5;
		gProbeHead = 0;
		IOLog("NativeA31Ufs: log probe found L%u unusable (last %llu bytes %u)\n", kLogLun,
		      logLast, logBytes);
		return;
	}
	if (kLogFirstBlock > logLast) {
		lastLba = publishedLastLba;
		gProbeState = 6;
		gProbeHead = 0;
		IOLog("NativeA31Ufs: log probe lba %llu is past L%u's %llu\n", kLogFirstBlock, kLogLun,
		      logLast);
		return;
	}
	out[8] = static_cast<uint8_t>(gCommands & 0xff);
	out[9] = static_cast<uint8_t>(gFailures & 0xff);
	IOReturn written = write(kLogLun, kLogFirstBlock, 1, out, kBlockBytes);
	gProbeWritten = static_cast<unsigned>(written);
	if (written != kIOReturnSuccess) {
		lastLba = publishedLastLba;
		gProbeState = 3;
		gProbeHead = 0;
		IOLog("NativeA31Ufs: log probe could not write (0x%x)\n", written);
		return;
	}
	// Durability first: without a cache flush the read-back below could come from the
	// device's write cache and look perfect while the partition stays empty on reset.
	IOReturn flushed = flush(kLogLun, kLogFirstBlock, 1);
	gProbeFlushed = static_cast<unsigned>(flushed);
	// S-156: reuse the in[] declared at function top (the duplicate declaration was removed).
	memset(in, 0, sizeof(in));
	IOReturn readBack = read(kLogLun, kLogFirstBlock, 1, in, kBlockBytes);
	if (readBack != kIOReturnSuccess) {
		lastLba = publishedLastLba;
		gProbeState = 4;
		gProbeHead = 0;
		IOLog("NativeA31Ufs: log probe could not read back (0x%x)\n", readBack);
		return;
	}
	// The probe is done with LUN 4's boundary; the block device goes back to its own.
	lastLba = publishedLastLba;
	unsigned same = 0;
	for (unsigned i = 0; i < kBlockBytes; ++i) {
		if (in[i] == out[i]) ++same;
	}
	gProbeSame = same;
	gProbeIo = lastIoStatus;
	gProbeScsi = lastIoScsi;
	gProbeKey = lastIoKey;
	gProbeAsc = lastIoAsc;
	gProbeAscq = lastIoAscq;
	gProbeHead = (static_cast<uint32_t>(in[0]) << 24) | (static_cast<uint32_t>(in[1]) << 16) |
	             (static_cast<uint32_t>(in[2]) << 8) | static_cast<uint32_t>(in[3]);
	gProbeState = same == kBlockBytes ? 1 : 2;
	// A short report on one line: the panel has room, and anything longer gets scrolled away.
	// The transport verdict rides on the same line because a device that answers GOOD leaves no
	// other trace at all: without it a zero read-back cannot be told apart from a silent refusal.
	// S-102 keeps the same numbers in gProbe* so the heartbeat thread can reprint them long after
	// this line has been scrolled off; printing once here still records the order of events.
	const char *verdict = same == kBlockBytes ? "MATCH" : "MISMATCH";
	IOLog("NativeA31Ufs: log probe lba %llu %s %u/%u flush 0x%x io %u scsi %02x %02x/%02x/%02x "
	      "(head %08x)\n",
	      kLogFirstBlock, verdict, same, kBlockBytes, flushed, lastIoStatus, lastIoScsi,
	      lastIoKey, lastIoAsc, lastIoAscq, gProbeHead);
}

IOReturn NativeA31Ufs::drainTrace()
{
	if (!ready || !traceBuffer) return kIOReturnNotReady;

	// The cursor is only committed after the write and the flush both succeed, so a refused
	// flush retries the same bytes next cycle instead of dropping them. Without this the
	// device's volatile write cache would be the only copy, and a reset would take it.
	uint32_t cursor = gTraceCursor;
	bool flushed_any = false;

	for (;;) {
		uint32_t got = a31pro_trace_take(reinterpret_cast<char *>(traceBuffer),
		                                 kTracePerFlush * kBlockBytes, &cursor);
		if (got == 0) break;

		uint32_t blocks = (got + kBlockBytes - 1) / kBlockBytes;
		if (blocks > kTracePerFlush) blocks = kTracePerFlush;
		uint32_t padded = blocks * kBlockBytes;
		if (padded > got) memset(traceBuffer + got, 0, padded - got);

		// Ring placement: the data region is exactly kTracePerFlush blocks, so each flush
		// overwrites the oldest one. The host walks backwards from head_seq.
		uint64_t target = kTraceDataBlock + (gTraceBlocks % kTraceBlocks);
		IOReturn status = write(kTraceLun, target, blocks, traceBuffer, kBlockBytes);
		if (status != kIOReturnSuccess) {
			gTraceFailures++;
			return status;
		}
		status = flush(kTraceLun, target, blocks);
		if (status != kIOReturnSuccess) {
			gTraceFailures++;
			return status;
		}

		gTraceBlocks += blocks;
		gTraceSeq++;
		gTraceCursor = cursor;
		flushed_any = true;
		if (got < kTracePerFlush * kBlockBytes) break;
	}

	if (!flushed_any) return kIOReturnSuccess;

	// Header last: a reset between the data flush and this write leaves the header pointing at
	// the previous flush, so the host reads one cycle stale rather than half a block of garbage.
	uint32_t *header = reinterpret_cast<uint32_t *>(traceBuffer);
	memset(header, 0, kBlockBytes);
	header[0] = kTraceMagic;
	header[1] = 1;                  // layout version
	header[2] = gTraceSeq;          // flushes completed; the newest data is at (seq-1)
	header[3] = kTraceBlocks;
	header[4] = kTracePerFlush;
	header[5] = kBlockBytes;
	header[6] = gTraceFailures;
	header[7] = gTraceBlocks;
	// Sweep progress rides the header so the next boot can continue where this one stopped.
	// 0xffffffff means "never recorded": a sweep that has not advanced yet.
	header[kTraceSweepWord] = gSweepAttempt;
	IOReturn status = write(kTraceLun, kTraceHeaderBlock, 1, traceBuffer, kBlockBytes);
	if (status != kIOReturnSuccess) {
		gTraceFailures++;
		return status;
	}
	return flush(kTraceLun, kTraceHeaderBlock, 1);
}

// S-157: persist gMilestoneBitmap/gMilestoneBootCount into the logProbe block tail.
// A read-modify-write of the one block keeps every other field (magic, counters, identity,
// the transport verdict) exactly as logProbeLocked() left them.  IORecursiveLock so a caller
// that already holds the bus (e.g. start()) cannot deadlock on re-entry.
void NativeA31Ufs::milestoneFlush()
{
	if (!ready) return;
	if (busLock) IORecursiveLockLock(busLock);
	uint8_t in[kBlockBytes];
	memset(in, 0, sizeof(in));
	if (read(kLogLun, kLogFirstBlock, 1, in, kBlockBytes) == kIOReturnSuccess &&
	    memcmp(in, "A31LOG01", 8) == 0) {
		uint8_t b[4];
		b[0] = static_cast<uint8_t>(gMilestoneBitmap & 0xff);
		b[1] = static_cast<uint8_t>((gMilestoneBitmap >> 8) & 0xff);
		b[2] = static_cast<uint8_t>((gMilestoneBitmap >> 16) & 0xff);
		b[3] = static_cast<uint8_t>((gMilestoneBitmap >> 24) & 0xff);
		memcpy(in + 32, b, 4);
		memcpy(in + 40, b, 4);
		b[0] = static_cast<uint8_t>(gMilestoneBootCount & 0xff);
		b[1] = static_cast<uint8_t>((gMilestoneBootCount >> 8) & 0xff);
		b[2] = static_cast<uint8_t>((gMilestoneBootCount >> 16) & 0xff);
		b[3] = static_cast<uint8_t>((gMilestoneBootCount >> 24) & 0xff);
		memcpy(in + 36, b, 4);
		memcpy(in + 44, b, 4);
		if (write(kLogLun, kLogFirstBlock, 1, in, kBlockBytes) == kIOReturnSuccess) {
			flush(kLogLun, kLogFirstBlock, 1);
		}
	}
	if (busLock) IORecursiveLockUnlock(busLock);
}

// The EDL sweep's persistent counter, recovered from the trace header at start().  Reading it
// back matters: the value that decides which candidate the next boot tries has to come from the
// flash that survived the reset, not from RAM that did not.
extern "C" uint32_t a31pro_sweep_index(void);
extern "C" void a31pro_sweep_advance(uint32_t next);

extern "C" uint32_t
a31pro_sweep_index(void)
{
	return gSweepAttempt == 0xffffffffU ? 0U : gSweepAttempt;
}

extern "C" void
a31pro_sweep_advance(uint32_t next)
{
	gSweepAttempt = next;
	// Commit immediately.  The very next thing the caller does is reset the machine, so a
	// header that only gets written on the next heartbeat would never reach the flash.
	NativeA31Ufs *service = static_cast<NativeA31Ufs *>(gA31UfsInstance);
	if (service != nullptr) {
		service->drainTrace();
	}
}

// Called from the S-094 heartbeat thread in bsd/kern/bsd_init.c. That thread is a kernel thread
// with no userland behind it, so it may sleep: the UFS path below polls for completion.
extern "C" void a31pro_trace_drain(void);

extern "C" void
a31pro_trace_drain(void)
{
	NativeA31Ufs *service = static_cast<NativeA31Ufs *>(gA31UfsInstance);
	if (service != nullptr) {
		service->drainTrace();
	}
}

// S-157: called from kern_exec.c at PID1 exec and at posix_spawn() to record progress in
// the logProbe block's tail, the only persistent channel we have (the console ring is stale).
// Does an in-memory OR plus an immediate write/flush of that one block, reusing the same
// busLock-protected read-modify-write pattern as a31pro_sweep_advance() so a concurrent drain
// cannot tear the block.  Safe from any context that can already do UFS I/O.
extern "C" void a31pro_milestone_set(uint32_t bit);
extern "C" void
a31pro_milestone_set(uint32_t bit)
{
	gMilestoneBitmap |= bit;
	NativeA31Ufs *service = static_cast<NativeA31Ufs *>(gA31UfsInstance);
	if (service == nullptr) return;
	service->milestoneFlush();
}

void NativeA31Ufs::stop(IOService *provider)
{
	// The context bank, its tables and its buffers stay as they are: the root this publishes is the
	// only way back into the machine, and unmapping under a mounted root cannot be undone.
	report("stop");
	IOService::stop(provider);
}

void NativeA31Ufs::free()
{
	if (traceBuffer != nullptr) {
		IOFreeData(traceBuffer, kTracePerFlush * kBlockBytes);
		traceBuffer = nullptr;
	}
	if (gA31UfsInstance == this) gA31UfsInstance = nullptr;
	OSSafeReleaseNULL(region);
	OSSafeReleaseNULL(tables);
	if (busLock) {
		IORecursiveLockFree(busLock);
		busLock = nullptr;
	}
	IOService::free();
}

// ---------------------------------------------------------------------------------------------
// NativeA31UfsBlock
// ---------------------------------------------------------------------------------------------

bool NativeA31UfsBlock::configure(NativeA31Ufs *service, uint32_t unit, uint64_t firstBlock,
                                  uint64_t blockCount, uint32_t bytes, const char *name,
                                  const char *volumeUUID)
{
	owner = service;
	lun = unit;
	base = firstBlock;
	blocks = blockCount;
	blockBytes = bytes;
	strlcpy(label, name, sizeof(label));
	if (volumeUUID) strlcpy(uuid, volumeUUID, sizeof(uuid));
	lock = IOLockAlloc();
	if (!lock) return false;
	// The staging buffer is heap, never a local array: a thread stack is 16 KiB and the largest
	// chunk this driver issues is 14 UFS blocks (57,344 bytes). Allocating it there once is what
	// keeps every later request off the stack.
	bounceBytes = kMaxChunkBlocks * kBlockBytes;
	bounce = static_cast<uint8_t *>(IOMallocData(bounceBytes));
	return bounce != nullptr;
}

bool NativeA31UfsBlock::start(IOService *provider)
{
	if (!lock || !owner || !IOBlockStorageDevice::start(provider)) return false;
	online = true;
	// Both of these are required for the device to become an IOMedia provider. Without the type
	// property the storage stack does not build the media; without registerService() the device
	// answers IOBlockStorageDevice calls and logs nothing, and the kernel waits on
	// <IOMedia, Apple_HFS> until it panics.
	setProperty(kIOBlockStorageDeviceTypeKey, kIOBlockStorageDeviceTypeGeneric);
	// Owner-cache carrier windows carry a filesystem UUID. The verified-block resolver
	// (A31OwnerRootBinding.cpp) matches IOMedia by BSD number and this exact UUID, so the
	// property must exist before registerService() publishes the media. The primary window
	// has no UUID and keeps the original behaviour.
	if (uuid[0]) setProperty("UUID", uuid);
	registerService();
	return true;
}

void NativeA31UfsBlock::stop(IOService *provider)
{
	online = false;
	IOBlockStorageDevice::stop(provider);
}

void NativeA31UfsBlock::free()
{
	if (bounce) {
		IOFreeData(bounce, bounceBytes);
		bounce = nullptr;
		bounceBytes = 0;
	}
	if (lock) {
		IOLockFree(lock);
		lock = nullptr;
	}
	IOBlockStorageDevice::free();
}

void NativeA31UfsBlock::reject(const char *why, uint64_t block, uint64_t count, uint64_t bytes)
{
	++gFailures;
	if (gRefusals >= kLogLines) return;
	++gRefusals;
	IOLog("NativeA31Ufs: %s: lba %llu x%llu (%llu bytes) refused: %s\n", label, block, count, bytes,
	      why);
}

IOReturn NativeA31UfsBlock::doAsyncReadWrite(IOMemoryDescriptor *buffer, UInt64 block, UInt64 count,
                                             IOStorageAttributes *attributes,
                                             IOStorageCompletion *completion)
{
	if (!buffer || !completion || !completion->action) return kIOReturnBadArgument;
	// A zero-length request is not an error: the storage stack issues one for a flush or an empty
	// deblocking step, and refusing it is what crashed the Data volume of the reference port.
	if (!count) {
		completion->action(completion->target, completion->parameter, kIOReturnSuccess, 0);
		return kIOReturnSuccess;
	}
	if (block >= blocks || count > blocks - block) {
		reject("outside the window", block, count, 0);
		return kIOReturnBadArgument;
	}
	const UInt64 bytes = count * blockBytes;
	if (buffer->getLength() < bytes) {
		reject("the descriptor is shorter than the request", block, count, bytes);
		return kIOReturnBadArgument;
	}
	if (!online || !owner) return kIOReturnNotReady;
	if (buffer->getDirection() != kIODirectionIn) {
		// Read-only on purpose: see the header. A write means something above us believes this is a
		// writable volume, and the answer has to be a hard refusal, not a silent no-op.
		reject("this window is read-only", block, count, bytes);
		return kIOReturnNotWritable;
	}
	IOLockLock(lock);
	IOReturn status = kIOReturnSuccess;
	UInt64 done = 0;
	// The descriptor's pages are staged through a bounce buffer, exactly as the reference driver
	// does: this ABI's IOMemoryDescriptor has no kernel mapping accessor, and writeBytes() is the
	// only supported way to land bytes in a kIODirectionIn descriptor from a PIO driver.
	// The chunk size is the driver's, not the request's: a partition scan asks for many megabytes
	// in one call, and a request-sized staging area would overrun both the buffer and the stack.
	const uint32_t chunkBlocks = owner->chunkLimit() ? owner->chunkLimit() : kMaxChunkBlocks;
	while (done < bytes) {
		const UInt64 remaining = (bytes - done) / blockBytes;
		const uint32_t take = remaining < chunkBlocks ? static_cast<uint32_t>(remaining)
		                                              : chunkBlocks;
		const uint32_t length = take * blockBytes;
		// `base` is the window's first LBA inside the LUN. Without it a read of block 0 of the
		// published disk would return the vendor GPT at LBA 0 instead of the window's own first
		// sector -- the failure this offset exists to prevent.
		status = owner->read(lun, base + block + done / blockBytes, take, bounce, blockBytes);
		if (status != kIOReturnSuccess) break;
		if (buffer->writeBytes(done, bounce, length) != length) {
			status = kIOReturnIOError;
			break;
		}
		done += length;
	}
	IOLockUnlock(lock);
	completion->action(completion->target, completion->parameter, status,
	                   status == kIOReturnSuccess ? bytes : 0);
	return status;
}
