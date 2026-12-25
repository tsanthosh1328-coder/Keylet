#!/usr/bin/env python3
"""Host-side test for Keylet Milestone 2 CTAPHID framing (Linux hidraw)."""

import glob
import os
import select
import struct
import sys

PACKET_SIZE = 64
CID_BROADCAST = 0xFFFFFFFF

CMD_PING = 0x01
CMD_MSG = 0x03
CMD_INIT = 0x06
CMD_WINK = 0x08
CMD_ERROR = 0x3F


def find_keylet_hidraw(vid: int = 0xCAFE, pid: int = 0x4004) -> str:
    target = f"{vid:08X}:{pid:08X}".upper()
    for path in sorted(glob.glob("/sys/class/hidraw/hidraw*")):
        uevent_path = os.path.join(path, "device", "uevent")
        try:
            with open(uevent_path, "r", encoding="utf-8") as f:
                content = f.read().upper()
        except OSError:
            continue
        if f"HID_ID=0003:{target}" in content:
            return os.path.join("/dev", os.path.basename(path))
    raise FileNotFoundError(
        f"Keylet ({vid:04x}:{pid:04x}) not found in /dev/hidraw*"
    )


def send_msg(fd: int, cid: int, cmd: int, payload: bytes) -> None:
    pkt = bytearray(PACKET_SIZE)
    struct.pack_into("<IB", pkt, 0, cid, cmd | 0x80)
    struct.pack_into(">H", pkt, 5, len(payload))
    first = payload[:57]
    pkt[7 : 7 + len(first)] = first
    # Linux hidraw expects leading report ID 0x00 for numbered/default report writes
    os.write(fd, b"\x00" + bytes(pkt))

    offset = len(first)
    seq = 0
    while offset < len(payload):
        cpkt = bytearray(PACKET_SIZE)
        struct.pack_into("<IB", cpkt, 0, cid, seq & 0x7F)
        chunk = payload[offset : offset + 59]
        cpkt[5 : 5 + len(chunk)] = chunk
        os.write(fd, b"\x00" + bytes(cpkt))
        offset += len(chunk)
        seq += 1


def recv_msg(fd: int, timeout: float = 2.0) -> tuple[int, int, bytes]:
    r, _, _ = select.select([fd], [], [], timeout)
    if not r:
        raise TimeoutError("Timed out waiting for CTAPHID init packet")
    pkt = os.read(fd, PACKET_SIZE)
    if len(pkt) != PACKET_SIZE:
        raise ValueError(f"Short HID packet: {len(pkt)} bytes")

    cid, cmd_byte = struct.unpack_from("<IB", pkt, 0)
    if not (cmd_byte & 0x80):
        raise ValueError(f"Expected init packet, got SEQ=0x{cmd_byte:02x}")
    cmd = cmd_byte & 0x7F
    (total_len,) = struct.unpack_from(">H", pkt, 5)
    data = bytearray(pkt[7 : 7 + min(total_len, 57)])

    expected_seq = 0
    while len(data) < total_len:
        r, _, _ = select.select([fd], [], [], timeout)
        if not r:
            raise TimeoutError("Timed out waiting for CTAPHID continuation packet")
        cpkt = os.read(fd, PACKET_SIZE)
        ccid, seq = struct.unpack_from("<IB", cpkt, 0)
        if ccid != cid or seq != expected_seq:
            raise ValueError(
                f"Bad continuation packet: cid=0x{ccid:08x} seq={seq} (exp {expected_seq})"
            )
        remaining = total_len - len(data)
        data.extend(cpkt[5 : 5 + min(remaining, 59)])
        expected_seq += 1

    return cid, cmd, bytes(data)


def main() -> int:
    dev = sys.argv[1] if len(sys.argv) > 1 else find_keylet_hidraw()
    print(f"Opening {dev}")
    fd = os.open(dev, os.O_RDWR)
    try:
        # 1. CTAPHID_INIT
        nonce = os.urandom(8)
        send_msg(fd, CID_BROADCAST, CMD_INIT, nonce)
        rcid, cmd, resp = recv_msg(fd)
        assert rcid == CID_BROADCAST and cmd == CMD_INIT and len(resp) == 17, resp
        assert resp[:8] == nonce
        (cid,) = struct.unpack_from("<I", resp, 8)
        proto, maj, minor, build, cap = struct.unpack_from("BBBBB", resp, 12)
        print(
            f"[PASS] INIT  -> cid=0x{cid:08x} proto={proto} "
            f"fw={maj}.{minor}.{build} cap=0x{cap:02x}"
        )

        # 2. CTAPHID_PING (short: 12 bytes)
        payload = b"hello-keylet"
        send_msg(fd, cid, CMD_PING, payload)
        rcid, cmd, resp = recv_msg(fd)
        assert rcid == cid and cmd == CMD_PING and resp == payload
        print(f"[PASS] PING  (12 B)")

        # 3. CTAPHID_PING (multi-packet: 200 bytes)
        big = bytes((i * 7 + 3) & 0xFF for i in range(200))
        send_msg(fd, cid, CMD_PING, big)
        rcid, cmd, resp = recv_msg(fd)
        assert rcid == cid and cmd == CMD_PING and resp == big
        print(f"[PASS] PING  (200 B multi-packet)")

        # 4. CTAPHID_WINK
        send_msg(fd, cid, CMD_WINK, b"")
        rcid, cmd, resp = recv_msg(fd)
        assert rcid == cid and cmd == CMD_WINK and resp == b""
        print("[PASS] WINK  (PC13 should blink rapidly for 1s)")

        # 5. U2F_VERSION (INS=0x03) -> "U2F_V2" + SW_NO_ERROR (0x9000)
        send_msg(fd, cid, CMD_MSG, b"\x00\x03\x00\x00\x00\x00\x00")
        rcid, cmd, resp = recv_msg(fd)
        assert rcid == cid and cmd == CMD_MSG and resp == b"U2F_V2\x90\x00", resp.hex()
        print("[PASS] U2F   VERSION -> 'U2F_V2' (9000)")

        # 6. Unknown U2F INS (0x42) -> SW_INS_NOT_SUPPORTED (0x6D00)
        send_msg(fd, cid, CMD_MSG, b"\x00\x42\x00\x00")
        rcid, cmd, resp = recv_msg(fd)
        assert rcid == cid and cmd == CMD_MSG and resp == b"\x6d\x00", resp.hex()
        print("[PASS] U2F   unknown INS -> 6d00 (SW_INS_NOT_SUPPORTED)")

        # 7. Truncated U2F_REGISTER (0 B data) -> SW_WRONG_LENGTH (0x6700)
        send_msg(fd, cid, CMD_MSG, b"\x00\x01\x00\x00")
        rcid, cmd, resp = recv_msg(fd)
        assert rcid == cid and cmd == CMD_MSG and resp == b"\x67\x00", resp.hex()
        print("[PASS] U2F   short REGISTER -> 6700 (SW_WRONG_LENGTH)")

        # 8. Unknown command -> CTAPHID_ERROR(0x01)
        send_msg(fd, cid, 0x2A, b"")
        rcid, cmd, resp = recv_msg(fd)
        assert rcid == cid and cmd == CMD_ERROR and resp == b"\x01", resp.hex()
        print("[PASS] ERROR invalid cmd -> 0x01")

    finally:
        os.close(fd)

    print("All CTAPHID + U2F_VERSION tests passed!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
