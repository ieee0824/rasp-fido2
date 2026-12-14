#!/usr/bin/env python3
"""Create a per-card FIDO2KEY.BIN or explicitly arm the next migration step."""
import argparse
import hashlib
import hmac
import os
from pathlib import Path
import secrets
import stat
import struct
import tempfile

SECTOR = 512
FILENAME = "FIDO2KEY.BIN"
ARM_OFFSET = 32 * SECTOR


def fresh():
    """Return a unique, empty store. The root key lives on the card itself."""
    data = bytearray(64 * SECTOR)
    key = secrets.token_bytes(32)
    data[:40] = b"ZWKROOT1" + key
    data[40:72] = hashlib.sha256(data[:40]).digest()
    for base, alg in ((1, -7), (33, -48)):
        record = bytearray(SECTOR)
        struct.pack_into("<8si", record, 0, b"ZWKMETA1", alg)
        record[480:] = hmac.digest(key, record[:480], "sha256")
        for index in (base, base + 1):
            data[index * SECTOR:(index + 1) * SECTOR] = record
    return bytes(data)


def arm_block(original: bytes) -> bytes:
    """Validate a portable store and build just its one-time consent sector."""
    if len(original) != 64 * SECTOR:
        raise ValueError("Unexpected store size")
    header = original[:SECTOR]
    key = header[8:40]
    if (header[:8] != b"ZWKROOT1" or not any(key) or any(header[72:])
            or not hmac.compare_digest(header[40:72], hashlib.sha256(header[:40]).digest())):
        raise ValueError("Invalid portable root header")
    for idx in (3, 4, 32, 35, 36):
        if any(original[idx * SECTOR:(idx + 1) * SECTOR]):
            raise ValueError("Already armed, bound, or nonempty binding sectors")
    for base, alg in ((1, -7), (33, -48)):
        marker = original[base * SECTOR:(base + 1) * SECTOR]
        mirror = original[(base + 1) * SECTOR:(base + 2) * SECTOR]
        if (marker != mirror or marker[:12] != struct.pack("<8si", b"ZWKMETA1", alg)
                or any(marker[80:480]) or (not any(marker[12:20]) and any(marker[20:80]))
                or not hmac.compare_digest(marker[480:], hmac.digest(key, marker[:480], "sha256"))):
            raise ValueError("Invalid or inconsistent portable markers")
    return b"ZWKARM02" + hashlib.sha256(header).digest() + bytes(SECTOR - 40)


def otp_arm_block(data: bytes) -> bytes:
    """Check V2 structure and build consent for the separate V3 migration firmware.

    Authentication of the V2 records and the provisioned OTP belongs to the board.
    This tool neither reads nor programs OTP.
    """
    if len(data) != 64 * SECTOR:
        raise ValueError("Unexpected store size")

    def sector(index):
        return data[index * SECTOR:(index + 1) * SECTOR]

    header = sector(0)
    if (header != sector(32) or header[:8] != b"ZWKBRD02" or not any(header[8:40])
            or any(header[40:480]) or not any(header[480:])):
        raise ValueError("Invalid or inconsistent V2 root headers")
    for index, alg in ((3, -7), (35, -48)):
        marker = sector(index)
        if (marker != sector(index + 1) or marker[:12] != struct.pack("<8si", b"ZWKMETA1", alg)
                or not any(marker[12:20]) or any(marker[80:480]) or not any(marker[480:])):
            raise ValueError("Invalid or inconsistent V2 markers")
    if any(any(sector(i)) for i in (5, 6, 7, 37, 38, 39, 31)):
        raise ValueError("Already armed or nonempty V3 migration sectors")
    source = b"".join(sector(i) for i in (0, 3, 4, 32, 35, 36))
    return b"ZWKARM03" + hashlib.sha256(source).digest() + bytes(SECTOR - 40)


def _write_consent(directory, offset, build_block):
    """Write only the consent sector, leaving credentials and all markers in place."""
    path = directory / FILENAME
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or before.st_size != 64 * SECTOR:
        raise ValueError("Expected an existing regular 32 KiB store")
    with open(path, "r+b", opener=lambda name, flags: os.open(
            name, flags | os.O_NOFOLLOW | os.O_NONBLOCK)) as file:
        current = os.fstat(file.fileno())
        if not stat.S_ISREG(current.st_mode) or not os.path.samestat(before, current):
            raise ValueError("Store changed while opening")
        original = file.read(64 * SECTOR + 1)
        block = build_block(original)
        file.seek(offset)
        file.write(block)
        verify(file, 0, original[:offset] + block + original[offset + SECTOR:])
        if file.read(1):
            raise OSError("Store size changed during verification")


def arm_binding(directory):
    _write_consent(directory, ARM_OFFSET, arm_block)


def exclusive(path):
    return open(path, "x+b", opener=lambda name, flags: os.open(name, flags, 0o600))


def verify(file, offset, data):
    file.flush()
    os.fsync(file.fileno())
    file.seek(offset)
    if file.read(len(data)) != data:
        raise OSError("Store verification failed")


def provision(directory):
    path = directory / FILENAME
    if os.path.lexists(path):
        raise FileExistsError(f"Existing store, refusing to overwrite {path}")
    data = fresh()
    # FAT has no hard links. Check the temporary copy, then exclusively create
    # the final file so a concurrent invocation cannot replace an existing key.
    with tempfile.TemporaryFile(dir=directory) as tmp:
        tmp.write(data)
        verify(tmp, 0, data)
        with exclusive(path) as file:
            file.write(data)
            verify(file, 0, data)


def qemu_image(path, arm=False):
    """Create a sparse 4 GiB SDHC fixture with one MBR FAT32 partition."""
    sectors = 4 * 1024**3 // SECTOR
    start, reserved, fat_size, cluster_size = 2048, 32, 4096, 16
    length = sectors - start
    clusters = (length - reserved - 2 * fat_size) // cluster_size
    mbr = bytearray(SECTOR)
    struct.pack_into("<B3sB3sII", mbr, 446, 0, b"\x20\x21\x00", 0x0C,
                     b"\xfe\xff\xff", start, length)
    mbr[510:] = b"\x55\xaa"

    boot = bytearray(SECTOR)
    boot[:11] = b"\xeb\x58\x90MSWIN4.1"
    struct.pack_into("<HBHBHHBHHHII", boot, 11, SECTOR, cluster_size, reserved,
                     2, 0, 0, 0xF8, 0, 63, 255, start, length)
    struct.pack_into("<IHHIHH", boot, 36, fat_size, 0, 0, 2, 1, 6)
    struct.pack_into("<BBB4s11s8s", boot, 64, 0x80, 0, 0x29,
                     secrets.token_bytes(4), b"NO NAME    ", b"FAT32   ")
    boot[510:] = b"\x55\xaa"
    info = bytearray(SECTOR)
    info[:4] = b"RRaA"
    struct.pack_into("<4sII", info, 484, b"rrAa", clusters - 5, 7)
    info[510:] = b"\x55\xaa"

    # Cluster 2 is the root directory. Clusters 3..6 hold the 32 KiB file.
    end = 0x0FFFFFFF
    fat = struct.pack("<7I", 0x0FFFFFF8, end, end, 4, 5, 6, end)
    data = fresh()
    if arm:
        data = data[:ARM_OFFSET] + arm_block(data) + data[ARM_OFFSET + SECTOR:]
    root = bytearray(SECTOR)
    root[:12] = b"FIDO2KEYBIN\x20"
    struct.pack_into("<HI", root, 26, 3, len(data))
    first_fat = start + reserved
    root_sector = first_fat + 2 * fat_size
    extents = [(0, mbr), (start, boot), (start + 1, info),
               (start + 6, boot), (start + 7, info),
               (first_fat, fat), (first_fat + fat_size, fat),
               (root_sector, root), (root_sector + cluster_size, data)]
    with exclusive(path) as file:
        file.truncate(sectors * SECTOR)
        for sector, block in extents:
            file.seek(sector * SECTOR)
            file.write(block)
        for sector, block in extents:
            verify(file, sector * SECTOR, block)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--qemu", action="store_true", help="create a new 4 GiB test image")
    step = parser.add_mutually_exclusive_group()
    step.add_argument("--arm-binding", action="store_true",
                      help="consent to serial binding at next boot on the intended Zero W")
    step.add_argument("--arm-otp-migration", action="store_true",
                      help="arm an existing V2 store for V3 on the original Zero W. Requires "
                           "already provisioned OTP and the separate migration firmware")
    parser.add_argument("path", type=Path, help="card directory or, with --qemu, new image path")
    args = parser.parse_args()
    if args.arm_otp_migration and args.qemu:
        parser.error("--arm-otp-migration requires an existing V2 directory, without --qemu")
    try:
        if args.qemu:
            qemu_image(args.path, arm=args.arm_binding)
        elif args.arm_otp_migration:
            _write_consent(args.path, 7 * SECTOR, otp_arm_block)
            print("Armed V2 store for the separate OTP migration firmware", args.path / FILENAME)
            return
        elif args.arm_binding:
            arm_binding(args.path)
        else:
            provision(args.path)
    except (OSError, ValueError) as error:
        parser.exit(1, f"Provisioning failed: {error}\n")
    print("Armed for binding on next boot" if args.arm_binding else "Created and verified",
          args.path if args.qemu else args.path / FILENAME)


if __name__ == "__main__":
    main()
