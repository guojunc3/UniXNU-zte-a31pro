# UniXNU-zte-a31pro

Device repository for the ZTE A31 Pro (A2022H / P875A02, SM8350 / Lahaina),
following the [UniXNU device repository specification](https://unixnu.com/porting/device-repository).

This repository contains the board-side sources only: configuration, device tree,
XNU patches, and the board package. It does **not** contain firmware binaries,
Apple proprietary files, keys, or per-device platform seeds.

## Current status (honest boundaries)

This is an **active bring-up, not a completed port** (as of 2026-12-04).
Verified on real hardware:

- `board.toml` is format 2 with `example = false`. It selects the
  `ipados-17.7.11-21H461` OS profile and generic arm64 components
  (A31 Pro has no FEAT_PAuth, so `arm64`, not `arm64e` — DEC-004).
- `feeds.toml` points at the sibling vendored `UniXNU-sm8350-common` via `local=`.
  No published `UniXNU-sm8350-common` repository exists (docs/devices/haydn.md:3).
- Kernel builds and images are assembled from this board configuration and booted
  on the device through EDL / fastboot. Boot currently reaches `launchd` in
  userspace: the dyld shared cache is mapped and the native-4K code-signature
  pre-hash completes. A UFS shared-DMA-buffer concurrency bug (S-198) was found
  and fixed on real hardware.
- `posix_spawn` / `restored_external` are **not yet reached** — userspace bring-up
  is in progress. No subsystem is claimed as Hardware Verified beyond the
  checkpoints stated here.

Still open / planned:

- `[firmware]` paths are **planned**: the UEFI repository shape is unresolved (D-1).
- `dts/a31pro.dts` exports ONE contiguous DRAM bank (`0xc0000000 + 0x1c0000000`)
  for the ADT handoff (Stage C / S-020). The low bank and 27 reservations remain
  documented, not exported.
- UFS/PHY/USB/GPU/PMIC/timer DEVICE TREE nodes are still deferred (Stage C/F/G).
  The SM8350 XNU patches live in `patches/xnu/` (device series).
- `porting.toml` records each area and is updated as host/device evidence arrives.
  The full bring-up record and state snapshots are kept in the private parent
  workspace and are intentionally not published here.

## Do not copy

- Any SM8550 register/DTS/memory/clock value (`SM8350 != SM8550`).
- The haydn vendored `ufsphy@1d80000/0x2000` — that is an SM8550 value; A31 Pro's
  original-firmware UFS PHY is `0x1d87000/0xe10` (docs/devices/odin.md:206).

## Host-side validation

Run from the parent UniXNU main checkout. The `verify_*` tools referenced below
live in that bring-up workspace, not in this repository:

```sh
python3 scripts/porting-record.py check --device <abs>/device/UniXNU-zte-a31pro
./unixnu status --json -D <abs>/device/UniXNU-zte-a31pro --out <abs>/_tmp/unixnu-s019
./unixnu defconfig a31pro_defconfig -D <abs>/device/UniXNU-zte-a31pro --out <abs>/_tmp/unixnu-s019
dtc -I dts -O dtb -i <abs>/device/UniXNU-sm8350-common/dts -o /tmp/a31pro.dtb <abs>/device/UniXNU-zte-a31pro/dts/a31pro.dts
```

The reproducible packaging entry point is:

```sh
scripts/package.sh --check --os ipados-17.7.11-21H461
scripts/package.sh --os ipados-17.7.11-21H461 --uefi ../uefi-zte-a31pro
```

`unixnu fetch` writes source pins to `unixnu.lock`. With the SoC source supplied
via `local=` there is no remote commit to pin, so no lock file is committed yet.
Copy `local.toml.example` to `local.toml` for machine-specific overrides (ignored
by Git).
