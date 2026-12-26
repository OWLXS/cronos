# Cronos

Universal Android proprietary blob extractor and dependency graph verifier written in Go.

Extracts firmware partitions and filesystems from four sources — **Full OTA zips** (`payload.bin`), **Fastboot directories** (`super.img`, `super.img_sparsechunk.*`, standalone `*.img`), **Samsung/generic `.tar`/`.tar.md5` archives** (`*.img.lz4`), and **rooted live devices via ADB** — and audits **dependency graph closure**: no missing `DT_NEEDED` libraries, no dangling init `.rc` binaries, and VINTF HAL cross-checks. Also diffs stock vs. root-patched boot images (`boot`, `init_boot`, `vendor_boot`, header v0–v4) to filter out KernelSU / Magisk / APatch modifications.

## Build

```bash
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o out/cronos ./cmd/cronos
```

## Recommended Flows

```bash
./flows/dump-from-zip.sh <ota.zip> [out/stock] [vendor,odm]
./flows/dump-from-fastboot.sh <fastboot-dir> [out/stock] [vendor,odm]
./flows/dump-from-tar.sh <AP_firmware.tar.md5> [out/stock] [vendor,odm]
./flows/boot-diff.sh [stock-boot.img] [init_boot|boot|vendor_boot] [serial]
./flows/dump-from-device.sh [out/device] [serial] [vendor,odm]
./flows/full-verify.sh [out/stock] [path/to/proprietary-files.txt]
```

## Direct CLI Usage

```bash
cronos dump --zip ota-or-fastboot.zip --out out/stock [--partitions vendor,odm]
cronos dump --dir fastboot_dir/ --out out/stock [--partitions vendor,odm]
cronos dump --tar AP_firmware.tar.md5 --out out/stock [--partitions vendor,odm]
cronos dump --adb [--serial X] --out out/device [--exclude-file out/boot-exclude.txt]
cronos verify --dir out/stock [--proprietary-list proprietary-files.txt] [--system-allowlist allow.txt]
cronos boot-diff --stock init_boot.img --patched init_boot-patched.img --out out/boot-exclude.txt
cronos report --dir out/stock
cronos version
```

Compatibility aliases: `ksu-diff` is an alias for `boot-diff`, and `--ksu-filter` is an alias for `--exclude-file`.

`verify` exits with code **1** if any `DT_NEEDED` node or listed proprietary file is missing (CI/script-friendly).

## Output Layout

```
out/stock/
├── partitions/          raw partition images (system.img, vendor.img, boot.img, ...)
├── files/               extracted filesystem trees (files/vendor/lib64/...)
├── dump-manifest.json   machine-readable partition inventory
└── README.txt           human-readable report: partitions, build.prop, vbmeta, graph, boot hashes
```

## Supported Formats & Filesystems

- **OTA `payload.bin`:** `REPLACE`, `REPLACE_BZ2`, `REPLACE_XZ`, `REPLACE_ZSTD`, `ZERO`, `DISCARD`
- **Fastboot & Tar:** `super.img` (sparse or raw), `super.img_sparsechunk.*`, standalone `*.img`, Samsung `.tar`/`.tar.md5` with `*.img.lz4`
- **Filesystems:** `ext4`, `erofs`, `f2fs`, `squashfs`, Android sparse images
- **Boot / Root Diff:** Android boot header **v0–v4** (`ANDROID!`, including empty-ramdisk GKI `boot.img`) and **`vendor_boot` v3/v4** (`VNDRBOOT`, including v4 multi-ramdisk tables)
- **Live ADB:** auto-discovers mounted AOSP & OEM partitions from `/proc/mounts` (e.g., `vendor`, `odm`, `mi_ext`, `my_product`, `prism`, `optics`), handles A/B slots and `/dev/block/mapper/`

## System Dependencies

Required depending on the source/filesystem used:
- Sparse / dynamic partitions: `simg2img`, `lpunpack`
- Filesystems: `debugfs` (`e2fsprogs`, plus `fakeroot` recommended), `extract.erofs` or `fsck.erofs` (`erofs-utils`), `dump.f2fs` (`f2fs-tools`) or `7z`, `unsquashfs` (`squashfs-tools`)
- Compression: `xz`, `zstd`, `lz4`
- Live device dump: `adb` (with root `su` on device)

## Limitations

- Delta OTAs (`BSDIFF`, `PUFFDIFF`, `ZUCCHINI`) require base partition images and are not supported — use a full OTA.
- Encrypted OEM containers (e.g., Oppo/OnePlus `.ofp`/`.ops`) must be decrypted beforehand.
- `--adb` requires a rooted device with working `su`.
- `verify` audits and reports gaps; final `Android.bp`/makefile generation remains with LineageOS `extract-utils`.
