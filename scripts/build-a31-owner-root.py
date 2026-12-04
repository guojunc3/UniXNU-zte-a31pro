#!/usr/bin/env python3
"""Compile the A31 Pro dev-only owner-root resolver with the recorded kext ABI.

Mirrors build-a31pro-ufs.py exactly (same compile record, same suppression
flags, same object audit) but compiles package/A31OwnerRoot/A31OwnerRootBinding.cpp.
It produces ONLY an object; force-loading it is a separate kernel-link change.

Usage (must run inside build-in-sandbox.sh so /mnt/d/... include paths resolve):

    _tmp/env/build-in-sandbox.sh python3 \
      /mnt/d/deepseek/A31Pro-UniXNU/device/UniXNU-zte-a31pro/scripts/build-a31-owner-root.py
"""
import json
import os
import struct
import subprocess
import sys
from pathlib import Path


def locate():
    here = Path(__file__).resolve()
    tree = device = None
    declared = os.environ.get('UNIXNU_DEVICE')
    if declared and (Path(declared) / 'board.toml').is_file():
        device = Path(declared)
    for ancestor in here.parents:
        if tree is None and (ancestor / '.cache/xnu-work').is_dir():
            tree = ancestor
        if device is None and (ancestor / 'device/UniXNU-zte-a31pro/board.toml').is_file():
            device = ancestor / 'device/UniXNU-zte-a31pro'
        if tree is not None and device is not None:
            break
    if device is None:
        raise SystemExit('cannot find device repository; set UNIXNU_DEVICE')
    if tree is None:
        tree = device.parents[1] / '_tmp/build/out/a31pro/ipados-17.7.11-21H461/a31pro/tree'
    return tree, device


TREE, DEVICE = locate()
RECORD = 'build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/iokit/DEVELOPMENT/IOPlatformExpert.cpo.json'
SOURCE = DEVICE / 'package/A31OwnerRoot/A31OwnerRootBinding.cpp'
OUT = DEVICE.parents[1] / '_tmp/build/a31-owner-root'
MACHO = (0xfeedfacf, 0x100000c, 0, 1)
LC_BUILD_VERSION = 0x32
DEPLOYMENT = (2, 0x110000)
SUPPRESS = ['-Wno-missing-designated-field-initializers', '-Wno-unused-but-set-global',
            '-Wno-unneeded-internal-declaration']


def compiler_command(record, source, destination, includes=()):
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
    command.extend(['-Wall', '-Wextra', '-Werror', '-Wno-unused-parameter',
                    '-Wno-c99-designator', '-Wno-reorder-init-list',
                    '-Wno-deprecated-enum-enum-conversion', '-Wno-unnecessary-virtual-specifier',
                    '-Wno-error=unknown-warning-option'] + SUPPRESS)
    for include in includes:
        command.extend(['-I', str(include)])
    return command


def check_object(path):
    data = path.read_bytes()
    magic, cpu, subtype, kind, count, _ = struct.unpack_from('<6I', data, 0)
    if (magic, cpu, subtype, kind) != MACHO:
        raise SystemExit('%s is not an ARM64 Mach-O object' % path)
    offset, deployment = 32, None
    for _ in range(count):
        command, length = struct.unpack_from('<II', data, offset)
        if command == LC_BUILD_VERSION:
            deployment = struct.unpack_from('<II', data, offset + 8)
        offset += length
    if deployment != DEPLOYMENT:
        raise SystemExit('%s has platform/deployment %s, expected %s' % (path, deployment, DEPLOYMENT))


def main():
    record_path = TREE / RECORD
    if not record_path.is_file():
        raise SystemExit('%s missing; run "unixnu build kernel" first' % record_path)
    # Kernel writes the record as a fragment (trailing comma, possibly several objects).
    decoder = json.JSONDecoder()
    record, _ = decoder.raw_decode(record_path.read_text().strip())
    if not SOURCE.is_file():
        raise SystemExit('%s missing' % SOURCE)

    OUT.mkdir(parents=True, exist_ok=True)
    destination = OUT / 'A31OwnerRootBinding.o'
    destination.unlink(missing_ok=True)
    includes = [TREE / 'build/storage-abi/include', DEVICE / 'scripts']
    command = compiler_command(record, SOURCE, destination, includes)
    (OUT / 'compile-command.json').write_text(json.dumps(command, indent=2) + '\n')
    result = subprocess.run(command, cwd=record['directory'],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    (OUT / 'compile.log').write_text(result.stdout)
    if result.returncode:
        sys.stderr.write(result.stdout[-8000:] + '\n')
        raise SystemExit('compiler rejected %s' % SOURCE)
    if not destination.is_file():
        raise SystemExit('compiler produced no object')
    check_object(destination)
    print('A31OwnerRoot: -Werror build and ARM64/iOS17 object audit passed -> %s' % destination)


if __name__ == '__main__':
    main()
