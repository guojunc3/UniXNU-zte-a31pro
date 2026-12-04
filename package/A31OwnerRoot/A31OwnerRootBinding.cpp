// SPDX-License-Identifier: BSD-2-Clause-Patent
// A31 Pro dev-only owner-root resolver.
//
// The UniXNU owner-cache chain (kern_exec.c native_owner_cache_prepare and
// vm_unix.c native_owner_shared_cache_carrier) asks two questions after the
// root is mounted:
//
//   native_verified_block_root_authorized(dev_t)       -- is this root device acceptable?
//   native_verified_block_volume_device(uuid,...)      -- find the BSD device of the volume
//                                                         carrying that UUID.
//
// On production devices these are answered by a crypto-verified binding to a
// signed VerifiedRoot manifest (see UniXNU-sheng/package/SourceRootBinding.cpp).
// This board has no VerifiedRoot archive and no iPhoneOS SDK to build one on
// this Linux host, so this resolver is the *development* substitute.  It is
// deliberately fail-closed: it answers "authorized" only when the boot argument
// `a31-owner-dev=1` is present, and it never bypasses the check implicitly.
// There is no signature verification here -- this file must never be shipped
// as a production root of trust.
//
// Contract (identical to SourceRootBinding.cpp so the kernel patches need no
// changes): a device is authorized iff it is the single IOMedia with that BSD
// number; a volume device is resolved iff exactly one IOMedia carries the
// requested 36-byte UUID property.  Dev mode replaces the crypto predicate
// `native_ufs_block_authenticates` with the boot-arg gate.

#include <IOKit/IOService.h>
#include <IOKit/IOBSD.h>
#include <libkern/c++/OSDictionary.h>
#include <libkern/c++/OSIterator.h>
#include <libkern/c++/OSNumber.h>
#include <libkern/c++/OSString.h>
#include <sys/types.h>
#include <sys/param.h>

extern "C" {
int PE_parse_boot_argn(const char *name, void *value, int len);
void kprintf(const char *format, ...);
}

extern "C" int native_verified_block_root_authorized(dev_t device);
extern "C" int native_verified_block_manifest_sha384(dev_t device, const char *uuid, uint8_t digest[48]);
extern "C" int native_verified_block_volume_device(const char *uuid, dev_t *device, char *path, size_t size);

static constexpr size_t kDigestBytes = 48;
static constexpr const char *kDevArg = "a31-owner-dev";

// Fail-closed development gate.  PE_parse_boot_argn fills `enabled` only when
// the argument is present; a missing or zero argument leaves it 0.
static int devEnabled(void)
{
    int enabled = 0;
    if (!PE_parse_boot_argn(kDevArg, &enabled, sizeof(enabled))) {
        return 0;
    }
    return enabled != 0;
}

// Return 1 when `device` names exactly one IOMedia.  In dev mode that single
// match is sufficient authorization; production would additionally require a
// verified UFS window below it (see SourceRootBinding.cpp).
static int singleMediaForDevice(dev_t device)
{
    OSDictionary *matching = IOService::serviceMatching("IOMedia");
    OSDictionary *properties = OSDictionary::withCapacity(2);
    OSNumber *mjr = OSNumber::withNumber(static_cast<unsigned>(major(static_cast<uint32_t>(device))), 32);
    OSNumber *mnr = OSNumber::withNumber(static_cast<unsigned>(minor(static_cast<uint32_t>(device))), 32);
    bool ready = matching && properties && mjr && mnr &&
                 properties->setObject(kIOBSDMajorKey, mjr) && properties->setObject(kIOBSDMinorKey, mnr) &&
                 matching->setObject("IOPropertyMatch", properties);
    OSSafeReleaseNULL(mnr);
    OSSafeReleaseNULL(mjr);
    OSSafeReleaseNULL(properties);
    OSIterator *iterator = ready ? IOService::getMatchingServices(matching) : nullptr;
    OSSafeReleaseNULL(matching);
    if (!iterator) return 0;

    unsigned matches = 0;
    while (OSObject *object = iterator->getNextObject()) {
        if (OSDynamicCast(IOService, object)) ++matches;
    }
    iterator->release();
    return matches == 1;
}

extern "C" int native_verified_block_root_authorized(dev_t device)
{
    if (!devEnabled()) return 0;
    if (device == static_cast<dev_t>(NODEV)) return 0;
    int ok = singleMediaForDevice(device);
    kprintf("A31OwnerRoot: dev root authorized dev=%d ok=%d\n", static_cast<int>(device), ok);
    return ok;
}

// No manifest exists in dev mode; report an all-zero digest and refuse.  The
// kernel only calls this on the verified path, which dev mode never claims to
// satisfy, so returning 0 here keeps verification fail-closed.
extern "C" int native_verified_block_manifest_sha384(dev_t device, const char *uuid, uint8_t digest[48])
{
    (void)device;
    (void)uuid;
    if (digest) bzero(digest, kDigestBytes);
    return 0;
}

extern "C" int native_verified_block_volume_device(const char *uuid, dev_t *device, char *path, size_t size)
{
    if (!devEnabled()) return 0;
    if (!uuid || !device || !path || size < 6 || strlen(uuid) != 36) return 0;
    *device = static_cast<dev_t>(NODEV);
    path[0] = 0;

    OSDictionary *matching = IOService::serviceMatching("IOMedia");
    OSDictionary *properties = OSDictionary::withCapacity(1);
    OSString *wanted = OSString::withCString(uuid);
    bool ready = matching && properties && wanted && properties->setObject("UUID", wanted) &&
                 matching->setObject("IOPropertyMatch", properties);
    OSSafeReleaseNULL(wanted);
    OSSafeReleaseNULL(properties);
    OSIterator *iterator = ready ? IOService::getMatchingServices(matching) : nullptr;
    OSSafeReleaseNULL(matching);
    if (!iterator) return 0;

    unsigned matches = 0;
    dev_t candidate = static_cast<dev_t>(NODEV);
    char candidatePath[64] = {};
    while (OSObject *object = iterator->getNextObject()) {
        IOService *media = OSDynamicCast(IOService, object);
        if (!media) continue;
        if (++matches != 1) { candidate = static_cast<dev_t>(NODEV); break; }
        OSString *identity = OSDynamicCast(OSString, media->getProperty("UUID"));
        OSString *name = OSDynamicCast(OSString, media->getProperty(kIOBSDNameKey));
        OSNumber *mjr = OSDynamicCast(OSNumber, media->getProperty(kIOBSDMajorKey));
        OSNumber *mnr = OSDynamicCast(OSNumber, media->getProperty(kIOBSDMinorKey));
        if (!identity || strcmp(identity->getCStringNoCopy(), uuid) || !name || !mjr || !mnr ||
            !name->getLength() || name->getLength() >= sizeof(candidatePath) - 6 ||
            name->getLength() >= size - 6 ||
            mjr->unsigned64BitValue() > 255 || mnr->unsigned64BitValue() > 0xffffff) {
            candidate = static_cast<dev_t>(NODEV);
            continue;
        }
        candidate = static_cast<dev_t>(makedev(mjr->unsigned32BitValue(), mnr->unsigned32BitValue()));
        snprintf(candidatePath, sizeof(candidatePath), "/dev/%s", name->getCStringNoCopy());
    }
    iterator->release();
    if (candidate == static_cast<dev_t>(NODEV) || matches != 1) return 0;
    *device = candidate;
    strlcpy(path, candidatePath, size);
    kprintf("A31OwnerRoot: dev volume %s -> %s\n", uuid, candidatePath);
    return 1;
}
