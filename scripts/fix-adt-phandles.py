#!/usr/bin/env python3
"""Add XNU phandle aliases to an existing ADT; preserve all other properties.

The converter patch patches/tools/adt-handoff.patch is still required when
building from DTS. Use this guard on extracted legacy ADTs before packaging.
Does not edit kernel instructions or contact a device.
"""
import argparse
from pathlib import Path
import struct


def fix(blob):
    offset = 0
    nodes = []
    def read():
        nonlocal offset
        if offset + 8 > len(blob):
            raise ValueError('truncated ADT node')
        np, nc = struct.unpack_from('<II', blob, offset)
        offset += 8
        props = {}
        for _ in range(np):
            if offset + 36 > len(blob):
                raise ValueError('truncated ADT property')
            name = blob[offset:offset+32].split(b'\0')[0].decode('ascii')
            size = struct.unpack_from('<I', blob, offset+32)[0]
            offset += 36
            if size & 0x80000000 or offset + ((size+3)&~3) > len(blob):
                raise ValueError('unsupported or truncated property')
            if name in props:
                raise ValueError('duplicate property: ' + name)
            props[name] = blob[offset:offset+size]
            offset += (size+3)&~3
        node = [props, []]
        nodes.append(node)
        node[1].extend(read() for _ in range(nc))
        return node
    root = read()
    if offset != len(blob):
        raise ValueError('ADT trailing bytes')
    handles, added = {}, 0
    for props, _ in nodes:
        values = [props[k] for k in ('phandle','linux,phandle','AAPL,phandle') if k in props]
        if not values:
            continue
        if len(set(values)) != 1 or len(values[0]) != 4:
            raise ValueError('phandle aliases disagree or are not u32')
        value = struct.unpack('<I', values[0])[0]
        if value in (0, 0xffffffff) or value in handles:
            raise ValueError('invalid/duplicate phandle')
        handles[value] = props
        if 'AAPL,phandle' not in props:
            props['AAPL,phandle'] = values[0]
            added += 1
    for props, _ in nodes:
        if 'interrupt-parent' in props:
            refs = props['interrupt-parent']
            if not refs or len(refs) % 4:
                raise ValueError('invalid interrupt-parent size')
            for (ref,) in struct.iter_unpack('<I', refs):
                target = handles.get(ref)
                if target is None or '#interrupt-cells' not in target:
                    raise ValueError(f'unresolved interrupt provider {ref}')
    def encode(node):
        props, children = node
        data = struct.pack('<II',len(props),len(children))
        for key, value in props.items():
            data += key.encode().ljust(32,b'\0') + struct.pack('<I',len(value))
            data += value + b'\0' * (-len(value)%4)
        return data + b''.join(encode(child) for child in children)
    return encode(root), added


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('input',type=Path)
    ap.add_argument('output',type=Path)
    args = ap.parse_args()
    if args.output.exists():
        ap.error('refuse existing output')
    result, count = fix(args.input.read_bytes())
    args.output.write_bytes(result)
    print(f'Added {count} AAPL,phandle aliases; all interrupt parents resolve')
