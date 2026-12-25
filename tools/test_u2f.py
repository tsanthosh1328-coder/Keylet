#!/usr/bin/env python3
"""End-to-end U2F (CTAP1) test for Keylet Milestone 4 (Linux hidraw)."""

import hashlib
import os
import struct
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from test_ctaphid import (
    CID_BROADCAST,
    CMD_INIT,
    CMD_MSG,
    find_keylet_hidraw,
    recv_msg,
    send_msg,
)

CMD_KEEPALIVE = 0x3B
INS_REGISTER = 0x01
INS_AUTHENTICATE = 0x02
INS_VERSION = 0x03

AUTH_CHECK_ONLY = 0x07
AUTH_ENFORCE_UP = 0x03

SW_NO_ERROR = 0x9000
SW_CONDITIONS_NOT_SAT = 0x6985
SW_WRONG_DATA = 0x6A80


def send_apdu(fd: int, cid: int, ins: int, p1: int, data: bytes) -> tuple[bytes, int]:
    """Send extended-length U2F APDU over CTAPHID_MSG and drain KEEPALIVE frames."""
    apdu = struct.pack(">BBBBBH", 0x00, ins, p1, 0x00, 0x00, len(data)) + data
    send_msg(fd, cid, CMD_MSG, apdu)

    keepalives = 0
    while True:
        rcid, cmd, resp = recv_msg(fd, timeout=20.0)
        assert rcid == cid, f"Unexpected CID 0x{rcid:08x}"
        if cmd == CMD_KEEPALIVE:
            keepalives += 1
            if keepalives == 1 and resp == b"\x02":
                print("  -> TAP PA0 (KEY) button on Black Pill...")
            continue
        assert cmd == CMD_MSG, f"Unexpected cmd 0x{cmd:02x}: {resp.hex()}"
        assert len(resp) >= 2
        sw = (resp[-2] << 8) | resp[-1]
        return resp[:-2], sw


def main() -> int:
    dev = sys.argv[1] if len(sys.argv) > 1 else find_keylet_hidraw()
    print(f"Opening {dev}")
    fd = os.open(dev, os.O_RDWR)
    try:
        # 1. CTAPHID_INIT
        nonce = os.urandom(8)
        send_msg(fd, CID_BROADCAST, CMD_INIT, nonce)
        _, cmd, resp = recv_msg(fd)
        assert cmd == CMD_INIT and resp[:8] == nonce
        (cid,) = struct.unpack_from("<I", resp, 8)
        print(f"[PASS] INIT -> cid=0x{cid:08x}")

        # 2. U2F_VERSION
        body, sw = send_apdu(fd, cid, INS_VERSION, 0x00, b"")
        assert sw == SW_NO_ERROR and body == b"U2F_V2", (body, hex(sw))
        print("[PASS] U2F_VERSION -> U2F_V2")

        # 3. U2F_REGISTER
        challenge = os.urandom(32)
        app_param = hashlib.sha256(b"https://keylet.local").digest()
        print("Testing U2F_REGISTER...")
        print("  -> TAP PA0 (KEY) button on Black Pill (15s timeout)...")
        body, sw = send_apdu(fd, cid, INS_REGISTER, 0x00, challenge + app_param)
        assert sw == SW_NO_ERROR, f"REGISTER failed with SW=0x{sw:04x}"

        assert body[0] == 0x05
        user_pub_raw = body[1:66]
        assert user_pub_raw[0] == 0x04
        kh_len = body[66]
        kh = body[67 : 67 + kh_len]
        rest = body[67 + kh_len :]

        # Parse DER X.509 certificate length from ASN.1 SEQUENCE header
        assert rest[0] == 0x30
        if rest[1] & 0x80:
            nlen = rest[1] & 0x7F
            cert_body_len = int.from_bytes(rest[2 : 2 + nlen], "big")
            cert_len = 2 + nlen + cert_body_len
        else:
            cert_len = 2 + rest[1]
        cert_der = rest[:cert_len]
        sig_der = rest[cert_len:]

        cert = x509.load_der_x509_certificate(cert_der)
        signed_data = b"\x00" + app_param + challenge + kh + user_pub_raw
        cert.public_key().verify(sig_der, signed_data, ec.ECDSA(hashes.SHA256()))
        print(
            f"[PASS] U2F_REGISTER (kh={kh_len} B, cert={cert_len} B, "
            f"attest sig verified!)"
        )

        # 4. U2F_AUTHENTICATE check-only (valid app_param -> 0x6985)
        auth_data = challenge + app_param + bytes([len(kh)]) + kh
        _, sw = send_apdu(fd, cid, INS_AUTHENTICATE, AUTH_CHECK_ONLY, auth_data)
        assert sw == SW_CONDITIONS_NOT_SAT, f"Expected 0x6985, got 0x{sw:04x}"
        print("[PASS] U2F_AUTHENTICATE check-only (valid handle -> 0x6985)")

        # 5. U2F_AUTHENTICATE check-only (wrong app_param -> 0x6A80)
        wrong_app = hashlib.sha256(b"https://evil.example").digest()
        bad_data = challenge + wrong_app + bytes([len(kh)]) + kh
        _, sw = send_apdu(fd, cid, INS_AUTHENTICATE, AUTH_CHECK_ONLY, bad_data)
        assert sw == SW_WRONG_DATA, f"Expected 0x6A80, got 0x{sw:04x}"
        print("[PASS] U2F_AUTHENTICATE check-only (wrong origin -> 0x6A80)")

        # 6. U2F_AUTHENTICATE enforce user presence
        auth_challenge = os.urandom(32)
        auth_data = auth_challenge + app_param + bytes([len(kh)]) + kh
        print("Testing U2F_AUTHENTICATE...")
        print("  -> TAP PA0 (KEY) button on Black Pill (15s timeout)...")
        body, sw = send_apdu(fd, cid, INS_AUTHENTICATE, AUTH_ENFORCE_UP, auth_data)
        assert sw == SW_NO_ERROR, f"AUTH failed with SW=0x{sw:04x}"

        up = body[0]
        ctr_bytes = body[1:5]
        (counter,) = struct.unpack(">I", ctr_bytes)
        auth_sig_der = body[5:]
        assert up == 0x01

        user_pub = ec.EllipticCurvePublicKey.from_encoded_point(
            ec.SECP256R1(), user_pub_raw
        )
        verify_data = app_param + bytes([up]) + ctr_bytes + auth_challenge
        user_pub.verify(auth_sig_der, verify_data, ec.ECDSA(hashes.SHA256()))
        print(
            f"[PASS] U2F_AUTHENTICATE (up={up}, counter={counter}, "
            f"assertion sig verified!)"
        )

    finally:
        os.close(fd)

    print("All Milestone 4 U2F end-to-end tests passed!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
