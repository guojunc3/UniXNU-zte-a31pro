#!/usr/bin/env python3
"""Compile the A31 Pro UFS block driver against the actual source-kernel ABI.

This builds exactly one object:

    build/a31pro-ufs/NativeA31Ufs.o     package/NativeA31Ufs/NativeA31Ufs.cpp

and deliberately does not make an archive. `scripts/bind-a31pro-storage.py` binds
NativeA31UfsBlock to the original IOBlockStorageDevice slot by slot and produces
build/a31pro-ufs/libNativeA31Ufs.a, which the kernel link force-loads through
CONFIG_XNU_EXTRA_LD_ARCHIVES. An archive built here would let the kernel link a
driver whose vtable was never checked against the recorded one.

Why replay a recorded command
-----------------------------
An XNU driver must be compiled with the same flags, SDK, deployment target and
preprocessor defines as the kernel objects it links against, or the Mach-O will
either fail to link or crash at run time. The kernel build records the exact
command it used for every object in a `.cpo.json` fragment; this script reads
that record, points it at the driver source and runs the compiler. Nothing about
the ABI is guessed.

The record this script reads is
build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/iokit/DEVELOPMENT/IOPlatformExpert.cpo.json
-- an IOKit C++ object built for the same machine configuration as the driver.

Usage (must run inside WSL, because the recorded include paths are /mnt/d/...):

    python3 device/UniXNU-zte-a31pro/scripts/build-a31pro-ufs.py
"""
import argparse
import json
import os
import struct
import subprocess
import sys
from pathlib import Path

def _locate():
    """Find the build tree and the device repository from wherever this file runs.

    unixnu copies every repository's scripts/ into <tree>/scripts/, so this file has two
    homes: device/UniXNU-zte-a31pro/scripts/ during development, and <tree>/scripts/ when
    the kernel step's archive list invokes it with cwd=<tree>. A fixed parents[N] index is
    only right for one of them, so both are discovered by what they contain.
    """
    here = Path(__file__).resolve()
    tree = device = None
    # `unixnu build kernel` exports this for its archive list, and it is exact when it is set.
    declared = os.environ.get('UNIXNU_DEVICE')
    if declared:
        candidate = Path(declared)
        if (candidate / 'board.toml').is_file():
            device = candidate
    for ancestor in here.parents:
        if tree is None and (ancestor / '.cache/xnu-work').is_dir():
            tree = ancestor
        if device is None and (ancestor / 'device/UniXNU-zte-a31pro/board.toml').is_file():
            device = ancestor / 'device/UniXNU-zte-a31pro'
        if tree is not None and device is not None:
            break
    if device is None:
        raise SystemExit('cannot find device/UniXNU-zte-a31pro from %s; '
                         'set UNIXNU_DEVICE to the device repository' % here)
    if tree is None:
        repository = device.parents[1]
        tree = repository / '_tmp/build/out/a31pro/ipados-17.7.11-21H461/a31pro/tree'
    return tree, device


TREE, DEVICE = _locate()

# The kernel object whose compile record is replayed. Any object from the same
# machine configuration would do; an IOKit C++ one keeps the language mode right.
RECORD = 'build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/iokit/DEVELOPMENT/IOPlatformExpert.cpo.json'

SOURCE = DEVICE / 'package/NativeUfs/NativeA31Ufs.cpp'
OUT = TREE / 'build/a31pro-ufs'

# MH_MAGIC_64, CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, MH_OBJECT.
MACHO = (0xfeedfacf, 0x100000c, 0, 1)
# LC_BUILD_VERSION with PLATFORM_IOS and the iOS 17.0 deployment target, which
# is what build-xnu-4k-baseline.sh passes (-miphoneos-version-min=17.0).
LC_BUILD_VERSION = 0x32
DEPLOYMENT = (2, 0x110000)

# --driver-mode=g++ keeps the C++ front end; the recorded command already has it.
# The kernel step exports CCC_OVERRIDE_OPTIONS for -Wmissing-designated-field-initializers and
# -Wunused-but-set-global; both fire from XNU's own headers under clang 24 and would be hard
# errors under -Werror. That export is inherited when this runs inside `unixnu build kernel`;
# when it runs by hand the two flags are added below so the result is identical either way.
SUPPRESS = ['-Wno-missing-designated-field-initializers', '-Wno-unused-but-set-global',
            # A31UfsScsiTransport.h defines a31_scsi_crc() as a `static` helper that this driver's
            # translation unit never calls; under -Werror that is an error unless it is silenced.
            # Silencing it is preferable to editing a header whose SHA the kernel builder pins.
            '-Wno-unneeded-internal-declaration']


def compiler_command(record, source, destination, includes=()):
    """The recorded command with this source and output, minus warnings that
    would make the driver a hard error under -Werror."""
    command, index, arguments = [], 0, record['arguments']
    while index < len(arguments):
        value = arguments[index]
        if value == record['file']:
            command.append(str(source))
        elif value == '-o':
            command.extend(['-o', str(destination)])
            index += 1
        elif value in ('-MF', '-MJ'):
            index += 1
        elif value == '-Xclang' and index + 1 < len(arguments) and arguments[index + 1].startswith('-W'):
            index += 1
        elif not value.startswith('-W') and value not in ('-MD', '-MP'):
            command.append(value)
        index += 1
    command.extend([
        '-Wall', '-Wextra', '-Werror', '-Wno-unused-parameter',
        '-Wno-c99-designator', '-Wno-reorder-init-list',
        '-Wno-deprecated-enum-enum-conversion', '-Wno-unnecessary-virtual-specifier',
        '-Wno-error=unknown-warning-option',
    ] + SUPPRESS)
    for include in includes:
        command.extend(['-I', str(include)])
    return command


def check_object(path):
    """Refuse an object the kernel would not accept: wrong architecture, wrong
    file type, or built for a different platform than the kernel."""
    data = path.read_bytes()
    magic, cpu, subtype, kind, count, _ = struct.unpack_from('<6I', data, 0)
    if (magic, cpu, subtype, kind) != MACHO:
        raise SystemExit('%s is not an ARM64 Mach-O object (magic %#x, cputype %#x, filetype %d)'
                         % (path, magic, cpu, kind))
    offset, deployment = 32, None
    for _ in range(count):
        command, length = struct.unpack_from('<II', data, offset)
        if command == LC_BUILD_VERSION:
            deployment = struct.unpack_from('<II', data, offset + 8)
        offset += length
    if deployment != DEPLOYMENT:
        raise SystemExit('%s is built for platform/deployment %s; the kernel is iOS 17.0 (%s)'
                         % (path, deployment, DEPLOYMENT))


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--dry-run', action='store_true',
                        help='print the command and check the inputs, compile nothing')
    args = parser.parse_args()

    record_path = TREE / RECORD
    if not record_path.is_file():
        raise SystemExit('%s is missing: the kernel step writes it on its first pass, '
                         'so run "unixnu build kernel" before this builder' % record_path)
    if not SOURCE.is_file():
        raise SystemExit('%s is missing' % SOURCE)
    # The kernel build writes the record with a trailing comma, as a fragment.
    record = json.loads(record_path.read_text().strip().rstrip(','))

    # build/storage-abi/include carries the IOStorageFamily headers the kernel step
    # prepared; scripts/ beside this file carries the A31Ufs*.h transport headers.
    includes = [TREE / 'build/storage-abi/include', DEVICE / 'scripts']
    for include in includes:
        if not include.is_dir():
            raise SystemExit('%s is missing' % include)

    OUT.mkdir(parents=True, exist_ok=True)
    destination = OUT / 'NativeA31Ufs.o'
    destination.unlink(missing_ok=True)
    command = compiler_command(record, SOURCE, destination, includes)
    (OUT / 'compile-command.json').write_text(json.dumps(command, indent=2) + '\n')
    if args.dry_run:
        print(' '.join(command))
        return

    result = subprocess.run(command, cwd=record['directory'],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    (OUT / 'compile.log').write_text(result.stdout)
    if result.returncode:
        sys.stderr.write(result.stdout[-8000:] + '\n')
        raise SystemExit('the compiler rejected %s' % SOURCE)
    if not destination.is_file():
        raise SystemExit('the compiler produced no object for %s' % SOURCE)
    check_object(destination)
    archive = OUT / 'libNativeA31Ufs.a'
    # A stale archive from an earlier, differently built source must never be linkable.
    archive.unlink(missing_ok=True)
    print('NativeA31Ufs: -Werror build and ARM64/iOS 17 object audit passed -> %s' % destination)
    print('NativeA31Ufs: the archive comes from scripts/bind-a31pro-storage.py')


if __name__ == '__main__':
    main()
