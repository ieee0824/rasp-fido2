#!/usr/bin/env python3
"""Regression test for serial-to-OTP migration on a disposable QEMU card only."""
from pathlib import Path
import subprocess
import sys
import tempfile

import provision

TOOLS = Path(__file__).resolve().parent
TARGET = TOOLS.parent / "target"
STORE = (2048 + 32 + 2 * 4096 + 16) * 512  # provision.qemu_image, cluster 3
PROFILES = ("es256", "ml-dsa-44")


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def snapshot(card):
    with card.open("rb") as stream:
        stream.seek(STORE)
        data = stream.read(32768)
    require(len(data) == 32768, "short fixture read")
    return data


def arm(card):
    original = snapshot(card)
    block = provision.otp_arm_block(original)
    require(len(block) == 512, "invalid OTP consent sector")
    offset = 7 * 512
    with card.open("r+b") as stream:
        stream.seek(STORE + offset)
        stream.write(block)
        provision.verify(stream, STORE, original[:offset] + block + original[offset + 512:])


def run(card, mode, profile, *action, fault=None):
    before = snapshot(card) if fault else None
    command = [sys.executable, TOOLS / "check_key.py", "--profile", profile,
               "--" + mode, card, *action]
    result = subprocess.run(command, capture_output=True, timeout=100)
    label = f"{mode} {profile} {action[0]}"
    if fault:
        require(snapshot(card) == before, f"{label} modified the store")
        require(result.returncode == 1 and b"boot failed" in result.stderr
                and fault.encode() in result.stderr, f"{label} expected {fault}")
        print(label, "rejected without writes", flush=True)
    else:
        require(result.returncode == 0, f"{label} failed")
        print(label, "OK", flush=True)


def regression(directory):
    card = directory / "test.img"
    provision.qemu_image(card, arm=True)
    old = {p: directory / f"old-{p}.cbor" for p in PROFILES}
    for profile in PROFILES:
        run(card, "qemu-bound", profile, "--register-to", old[profile])
    run(card, "qemu-otp-migrate", "es256", "--probe", fault="OTP vault fault")
    arm(card)
    run(card, "qemu-otp", "es256", "--probe", fault="OTP vault fault")
    run(card, "qemu-otp-migrate", "es256", "--probe")
    for profile in PROFILES:
        run(card, "qemu-otp", profile, "--authenticate-from", old[profile])
    run(card, "qemu-wrong-otp", "es256", "--probe", fault="OTP vault fault")
    run(card, "qemu-empty-otp", "es256", "--probe", fault="OTP secret fault")
    run(card, "qemu-bound", "es256", "--probe", fault="Board binding fault")
    for profile in PROFILES:
        new = directory / f"new-{profile}.cbor"
        run(card, "qemu-otp", profile, "--register-to", new)
        require(new.read_bytes() != old[profile].read_bytes(), "credential repeated")
        run(card, "qemu-otp", profile, "--authenticate-from", new)
    for profile in PROFILES:
        run(card, "qemu-otp", profile, "--authenticate-from", old[profile])


if __name__ == "__main__":
    if len(sys.argv) != 1:
        sys.exit("Usage: python tools/test_otp.py")
    require(TARGET.is_dir() and not TARGET.is_symlink(), "build QEMU images in target/ first")
    with tempfile.TemporaryDirectory(prefix="otp-regression-", dir=TARGET) as path:
        regression(Path(path))
    print("OTP migration, refusal and persistence checks passed")
