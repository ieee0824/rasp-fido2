#!/usr/bin/env python3
"""Local RP test for the Zero W prototype. Only public credentials can be exported."""

import argparse
from base64 import urlsafe_b64encode
from contextlib import contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
import secrets
import select
import stat
import subprocess
import sys
import time

import cbor2
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, mldsa

RP = "example.test"
PROFILES = {"es256": -7, "ml-dsa-44": -48}
SIMULATOR = Path(__file__).resolve().parents[1] / "target/release/simulator"
INIT, PING, CBOR, KEEPALIVE, ERROR = 0x86, 0x81, 0x90, 0xBB, 0xBF


def check(condition, error):
    if not condition:
        raise ValueError(error)


def sd_image(path):
    check("," not in os.fspath(path), "commas are not allowed in SD paths")
    path = path.parent.resolve(strict=True) / path.name
    check("," not in str(path), "commas are not allowed in SD paths")
    meta = path.lstat()
    check(stat.S_ISREG(meta.st_mode) and meta.st_size == 4 * 1024**3 and os.access(path, os.W_OK),
          "expected a writable regular 4 GiB SD test image, not a symlink")
    return path


@contextmanager
def simulator(profile, qemu, qemu_sd=None):
    if qemu_sd is not None and not qemu:
        qemu = "qemu-sd"
    if qemu:
        image = SIMULATOR.parents[1] / qemu / (profile + ".img")
        command = ["qemu-system-arm", "-M", "raspi0", "-display", "none", "-serial", "stdio",
                   "-monitor", "none", "-bios", image]
        if qemu_sd is not None:
            command += ["-drive", f"file={sd_image(qemu_sd)},if=sd,format=raw,cache=writethrough"]
    else:
        command = [SIMULATOR, "--auto-touch", "--profile", profile]
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0) as proc:
        def receive_exact(count, timeout):
            data = bytearray()
            deadline = time.monotonic() + timeout
            while len(data) < count:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not select.select([proc.stdout], [], [], remaining)[0]:
                    raise TimeoutError("simulator timed out")
                chunk = proc.stdout.read(count - len(data))
                check(chunk, "simulator exited")
                data.extend(chunk)
            return bytes(data)

        try:
            if qemu:
                startup = b""
                while not startup.endswith(b"READY\n"):
                    startup += receive_exact(1, 15)
                    check(len(startup) <= 128 and b"fault" not in startup, f"boot failed {startup!r}")
                print(startup.decode("ascii").strip())
            yield proc.stdin.write, lambda t: receive_exact(64, t)
        finally:
            proc.stdin.close()
            if qemu:
                proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()


def lab_devices():
    try:
        import hid  # Optional cython-hidapi, only needed on the real USB path.
    except ImportError:
        sys.exit("Install hidapi in the test environment for USB access.")
    for entry in hid.enumerate(0xFFFF, 0x0001):
        if entry.get("usage_page") == 0xF1D0 and entry.get("usage") == 1:
            yield os.fsdecode(entry["path"])


@contextmanager
def hardware(path):
    check(path in lab_devices(), "Select a Zero W test device path from --list.")
    import hid
    dev = hid.device()
    dev.open_path(os.fsencode(path))

    def write(packet):
        # HIDAPI expects report ID zero even though it isn't sent over USB.
        check(dev.write(b"\x00" + packet) in (64, 65), "short HID write")

    try:
        yield write, lambda timeout: bytes(dev.read(64, max(1, int(timeout * 1000))))
    finally:
        dev.close()


class Link:
    def __init__(self, write, read):
        self.write, self.read = write, read
        self.cid = b"\xff" * 4
        nonce = secrets.token_bytes(8)
        reply = self.exchange(INIT, nonce)
        check(len(reply) == 17 and reply[:8] == nonce, "INIT nonce or size")
        check(reply[8:12] not in (self.cid, bytes(4)), "reserved channel")
        check(reply[12] == 2 and reply[16] & 4, "missing CTAPHID CBOR support")
        self.cid = reply[8:12]

    def exchange(self, command, request):
        packet = self.cid + bytes([command]) + len(request).to_bytes(2, "big")
        self.write((packet + request[:57]).ljust(64, b"\0"))
        for seq, offset in enumerate(range(57, len(request), 59)):
            packet = self.cid + bytes([seq]) + request[offset:offset + 59]
            self.write(packet.ljust(64, b"\0"))

        deadline = time.monotonic() + 45

        def receive():
            while (remaining := deadline - time.monotonic()) > 0:
                report = self.read(remaining)
                check(len(report) == 64, "short or missing HID report")
                if report[:4] == self.cid:
                    return report
            raise TimeoutError("CTAPHID deadline exceeded")

        first = receive()
        while first[4] == KEEPALIVE:
            check(first[5:7] == b"\x00\x01" and first[7] in (1, 2), "invalid KEEPALIVE")
            first = receive()
        check(first[4] != ERROR, f"CTAPHID error 0x{first[7]:02x}")
        check(first[4] == command, "unexpected CTAPHID command")
        length = int.from_bytes(first[5:7], "big")
        check(length <= 4096, "oversize response")
        data = bytearray(first[7:])
        seq = 0
        while len(data) < length:
            part = receive()
            check(part[4] == seq, "CTAPHID sequence mismatch")
            data.extend(part[5:])
            seq += 1
        return bytes(data[:length])

    def ctap(self, cmd, args=None, expected=0):
        request = bytes([cmd])
        if args is not None:
            request += cbor2.dumps(args, canonical=True)
        response = self.exchange(CBOR, request)
        check(response, "empty CTAP response")
        check(response[0] == expected,
              f"CTAP 0x{cmd:02x}: expected 0x{expected:02x}, got 0x{response[0]:02x}")
        if expected:
            check(len(response) == 1, "extra data after CTAP error")
            return
        return decode(response[1:])


def decode(raw):
    obj = cbor2.loads(raw, max_depth=4, allow_indefinite=False, allow_duplicate_keys=False)
    check(isinstance(obj, dict) and cbor2.dumps(obj, canonical=True) == raw, "invalid CBOR map")
    return obj


def client_hash(operation):
    challenge = urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode()
    client = {"type": "webauthn." + operation, "challenge": challenge, "origin": "https://" + RP}
    return sha256(json.dumps(client, separators=(",", ":")).encode()).digest()


def verifier(cose, alg):
    check(cose[3] == alg, "COSE algorithm mismatch")
    if alg == -7:
        check(set(cose) == {1, 3, -1, -2, -3} and cose[1] == 2 and cose[-1] == 1, "EC2 key")
        check(len(cose[-2]) == len(cose[-3]) == 32, "P-256 coordinate size")
        key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), b"\x04" + cose[-2] + cose[-3])
        return lambda sig, data: key.verify(sig, data, ec.ECDSA(hashes.SHA256()))
    check(set(cose) == {1, 3, -1} and cose[1] == 7 and len(cose[-1]) == 1312, "AKP key")
    return mldsa.MLDSA44PublicKey.from_public_bytes(cose[-1]).verify


def params(alg):
    return [{"type": "public-key", "alg": alg}]


def exercise(link, alg, probe=False, hardware_prompts=False, register_to=None, authenticate_from=None):
    sizes = (1, 57, 58, 116, 117, 180, 3858, 4096) if probe else (180,)
    for size in sizes:
        ping = secrets.token_bytes(size)
        check(link.exchange(PING, ping) == ping, f"PING mismatch at {size} bytes")
    info = link.ctap(4)
    check("FIDO_2_0" in info[1] and len(info[3]) == 16 and info[4]["up"], "GetInfo")
    check(info[5] == 4096 and not info[4].get("rk"), "unexpected device capabilities")
    check(info.get(10) == params(alg), "device profile differs from --profile")
    print("INIT / PING / GetInfo OK")
    if probe:
        print(f"COSE {alg}, PING sizes {sizes}, no credentials created")
        return

    if authenticate_from is not None:
        meta = authenticate_from.lstat()
        check(stat.S_ISREG(meta.st_mode) and 0 < meta.st_size <= 4096, "invalid public record file")
        record = decode(authenticate_from.read_bytes())
        check(set(record) == {"alg", "descriptor", "publicKey"} and record["alg"] == alg,
              "public record format or profile mismatch")
        descriptor = record["descriptor"]
        check(set(descriptor) == {"type", "id"} and descriptor["type"] == "public-key"
              and isinstance(descriptor["id"], bytes) and len(descriptor["id"]) == 32,
              "invalid credential descriptor")
        verify = verifier(record["publicKey"], alg)
    else:
        if register_to is not None:
            check(not os.path.lexists(register_to), "public record already exists")
        descriptor, cose, verify = register(link, alg, info[3])
        if register_to is not None:
            record = {"alg": alg, "descriptor": descriptor, "publicKey": cose}
            fd = os.open(register_to, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as output:
                output.write(cbor2.dumps(record, canonical=True))
            print(f"Public credential written to {register_to}")
            return
        if hardware_prompts:
            # Keep the ACT LED steady between the two touch prompts.
            time.sleep(3)
    authenticate(link, descriptor, verify)


def register(link, alg, aaguid):
    create = {1: client_hash("create"), 2: {"id": RP, "name": "Local test"},
              3: {"id": secrets.token_bytes(16), "name": "test"}, 4: params(alg)}
    other = -48 if alg == -7 else -7
    link.ctap(1, {**create, 1: client_hash("create"), 4: params(other)}, expected=0x26)
    print("Registering example.test (tap and release when the LED blinks on hardware)", flush=True)
    reg = link.ctap(1, create)
    data, att = reg[2], reg[3]
    check(reg[1] == "packed" and set(att) == {"alg", "sig"} and att["alg"] == alg, "attestation")
    prefix = sha256(RP.encode()).digest()
    check(data[:55] == prefix + b"\x41" + bytes(4) + aaguid + b"\x00\x20", "registration data")
    descriptor = {"id": data[55:87], "type": "public-key"}
    cose = decode(data[87:])
    verify = verifier(cose, alg)
    verify(att["sig"], data + create[1])
    print("MakeCredential / self-attestation / algorithm isolation OK", flush=True)
    return descriptor, cose, verify


def authenticate(link, descriptor, verify):
    prefix = sha256(RP.encode()).digest()
    get = {1: RP, 2: client_hash("get"), 3: [descriptor]}
    link.ctap(2, {**get, 1: "another.test", 2: client_hash("get")}, expected=0x2E)
    print("Authenticating (tap and release when the LED blinks on hardware)", flush=True)
    result = link.ctap(2, get)
    check(result[1] == descriptor, "credential mismatch")
    check(result[2] == prefix + b"\x01" + bytes(4), "RP ID, UP flag or counter")
    verify(result[3], result[2] + get[2])
    try:
        verify(result[3], result[2] + client_hash("get"))
    except InvalidSignature:
        print("GetAssertion / RP isolation / challenge binding OK")
    else:
        raise ValueError("signature accepted for an unrelated challenge")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=PROFILES, default="es256")
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--probe", action="store_true", help="only INIT, PING and GetInfo, no touch needed")
    action.add_argument("--register-to", type=Path, metavar="PATH",
                        help="register only and create a new public CBOR credential file")
    action.add_argument("--authenticate-from", type=Path, metavar="PATH",
                        help="authenticate only, using a previously saved public CBOR credential")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--hid-path", help="explicit USB test device path from --list")
    mode.add_argument("--qemu", action="store_const", const="qemu", help="run the ARM test image via PL011")
    mode.add_argument("--qemu-touch", action="store_const", dest="qemu", const="qemu-touch",
                      help="run the ARM test image with synthetic GPIO edge counts")
    mode.add_argument("--list", action="store_true", help="list matching USB prototype paths only")
    disk_modes = {
        "qemu-sd": "run the ARM SD test image with a writable 4 GiB raw test disk",
        "qemu-bound": "boot the board-bound image on simulated board A",
        "qemu-other": "boot the board-bound image on simulated board B",
        "qemu-otp": "boot simulated board A with a synthetic OTP secret",
        "qemu-otp-migrate": "migrate an explicitly armed V2 fixture with a synthetic OTP secret",
        "qemu-wrong-otp": "boot simulated board A with a different synthetic OTP secret",
        "qemu-empty-otp": "boot simulated board A with empty OTP",
    }
    for name, description in disk_modes.items():
        mode.add_argument("--" + name, type=Path, metavar="PATH", help=description)
    args = parser.parse_args()
    for name in disk_modes:
        disk = getattr(args, name.replace("-", "_"))
        if disk is not None:
            args.qemu, args.qemu_sd = name, disk
            break
    if args.list:
        if args.register_to or args.authenticate_from or args.probe:
            parser.error("--list cannot perform a test")
        for path in lab_devices():
            print(path)
        return
    transport = (hardware(args.hid_path) if args.hid_path is not None
                 else simulator(args.profile, args.qemu, args.qemu_sd))
    with transport as connection:
        exercise(Link(*connection), PROFILES[args.profile], args.probe, args.hid_path is not None,
                 args.register_to, args.authenticate_from)


if __name__ == "__main__":
    try:
        main()
    except (InvalidSignature, OSError, ValueError, KeyError, TypeError, cbor2.CBORDecodeError) as exc:
        sys.exit(f"FAIL: {type(exc).__name__} {exc}")
