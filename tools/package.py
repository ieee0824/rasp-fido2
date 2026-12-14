#!/usr/bin/env python3
"""Build both USB profiles and bundle official Pi boot files, without touching any SD card."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from subprocess import run
from urllib.request import urlopen
from zipfile import ZIP_DEFLATED, ZipFile

ROOT = Path(__file__).resolve().parents[1]
REV = "12de368723b8825d0b06e2227ada0fa5680b55b0"
BASE = f"https://raw.githubusercontent.com/raspberrypi/firmware/{REV}/boot"
FILES = {
    "LICENCE.broadcom": "c7283ff51f863d93a275c66e3b4cb08021a5dd4d8c1e7acc47d872fbe52d3d6b",
    "bootcode.bin": "3d04e3f6b3c62981c38a31429cae62aab14cfd99dedd56403c36216ac08bb16d",
    "fixup.dat": "f81b89fe4cc360a653ecffd832d403fb9156848c77c608f547102803495ee173",
    "start.elf": "2576d0f816a9e38372ff13544797caf27b73df8f5572310c6e1c3213dafcd3dd",
}


def boot_files():
    cache = ROOT / "target" / "boot"
    cache.mkdir(parents=True, exist_ok=True)
    files = {}
    for name, expected in FILES.items():
        path = cache / name
        if path.is_file():
            content = path.read_bytes()
        else:
            with urlopen(f"{BASE}/{name}", timeout=30) as response:
                content = response.read()
        if sha256(content).hexdigest() != expected:
            raise SystemExit(f"SHA-256 mismatch: {path}")
        if not path.exists():
            path.write_bytes(content)
        files[name] = content
    return files


def main():
    parser = ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--touch", dest="mode", action="store_const", const="touch", help="volatile GPIO17 touch input")
    modes.add_argument("--sd", dest="mode", action="store_const", const="sd", help="touch with SD storage, provision separately")
    modes.add_argument("--bound", dest="mode", action="store_const", const="bound", help="board-bound SD, arm explicitly before initial boot")
    modes.add_argument("--otp", dest="mode", action="store_const", const="otp", help="existing OTP vault only")
    modes.add_argument("--otp-migrate", dest="mode", action="store_const", const="otp-migrate", help="explicit V2 to V3 migration with pre-provisioned OTP")
    mode = parser.parse_args().mode or "usb"
    files = boot_files()
    for profile in ("es256", "ml-dsa-44"):
        run([ROOT / "tools" / "build.sh", profile, mode], cwd=ROOT, check=True)
        dist = ROOT / "dist"
        name_prefix = f"{mode}-{profile}" if mode != "usb" else profile
        source = dist / name_prefix
        for name, content in files.items():
            (source / name).write_bytes(content)
        names = [*FILES, "config.txt", "kernel.img"]
        archive = dist / f"zero-w-{name_prefix}.zip"
        with ZipFile(archive, "w", compression=ZIP_DEFLATED) as out:
            for name in names:
                out.write(source / name, name)
        with ZipFile(archive) as check:
            if check.testzip() or check.namelist() != names:
                raise SystemExit(f"Archive verification failed: {archive}")
        print(sha256(archive.read_bytes()).hexdigest(), archive.name)


if __name__ == "__main__":
    main()
