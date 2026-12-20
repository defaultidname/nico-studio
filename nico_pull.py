"""
nico_pull.py — Standalone Windows/Python client for Snap Spectacles 2 ("Nico")
BLE pairing, device info, and local Wi-Fi MP4 video download (no Snapchat).

The contents of this file are subject to the Common Public Attribution License
Version 1.0 (the "License"); you may not use this file except in compliance with
the License. You may obtain a copy of the License at
https://opensource.org/license/CPAL-1.0. The License is based on the Mozilla
Public License Version 1.1 but Sections 14 and 15 have been added to cover use
of software over a computer network and provide for limited attribution for the
Original Developer. In addition, Exhibit A has been modified to be consistent
with Exhibit B.

Software distributed under the License is distributed on an "AS IS" basis,
WITHOUT WARRANTY OF ANY KIND, either express or implied. See the License for
the specific language governing rights and limitations under the License.

The Original Code is the Malibu iOS application source code
(https://github.com/Cynostial/malibu), except third-party material identified
in Malibu's LEGAL notice.
The Original Developer and Initial Developer is Leon M'laiel (Cynostial).
All portions of the Original Code written by Leon M'laiel (Cynostial) are
Copyright (c) 2026 Leon M'laiel. All Rights Reserved.

See LICENSE and CHANGES.md for full license text and modification history.

Documented flow only (no undocumented or destructive opcodes):
  pair: cmd 80 (X25519) -> ProofVM -> cmd 116 (PeerVerif) -> cmd 113 (BLE nonces)
        -> cmd 16 (serial/key confirm) -> cmd 115 (UserAssociation)
  info: cmd 42 (battery), 106 (charger), 16 (serial), 0 (firmware), 37 (frame), 150 (storage)
  pull: cmd 21 (start 2.4 GHz AP) -> Wi-Fi join -> TCP 192.168.42.1:1234
        -> type 2 media nonces -> catalogue -> resumable range download -> cmd 22 (stop AP)
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import hashlib
import hmac
import json
import os
import secrets
import socket
import struct
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

# ---- Constants ----
APP_DIR = Path(__file__).resolve().parent
DEFAULT_PROOF_BIN = APP_DIR / "ProofVM.bin"
FALLBACK_PROOF_BIN = APP_DIR / "malibu_ref" / "Malibu" / "ProofVM.bin"
DEFAULT_STATE_FILE = APP_DIR / "nico_pairing.json"
DEFAULT_OUT_DIR = APP_DIR / "nico_downloads"

SNAP_COMPANY_ID = 0x03C2
PAIRING_MARKERS = {
    b"070": "Nico (070)",
    b"050": "Spectacles 2 Original (050)",
}

BLE_SERVICE_UUID = "0000fe45-0000-1000-8000-00805f9b34fb"
BLE_WRITE_UUID = "6e400002-b5a3-f393-e0a9-e50e24dcca9e"
BLE_NOTIFY_UUID = "6e400003-b5a3-f393-e0a9-e50e24dcca9e"
BLE_DEVICE_NAME_UUID = "00002a00-0000-1000-8000-00805f9b34fb"
BLE_SERVICE_CHANGED_UUID = "00002a05-0000-1000-8000-00805f9b34fb"

MEDIA_HOST = "192.168.42.1"
MEDIA_PORT = 1234

FRAME_NAMES = {
    0: "Onyx",
    1: "Ruby",
    2: "Sapphire",
    3: "Veronica",
    4: "Nico",
}

# Measured circle inside Nico's 1280x1280 frame is diameter 1220px (r=610px centered at 639.5).
# Each preset fits cleanly inside r<=601.3px (8+ px inside the white mask -> zero white corners).
CROP_PRESETS: Dict[str, Tuple[int, int]] = {
    "16:9": (1048, 590),
    "4:3": (960, 720),
    "1:1": (848, 848),
    "9:16": (590, 1048),
}


def find_ffmpeg() -> str:
    import shutil

    exe = shutil.which("ffmpeg")
    if exe:
        return exe
    try:
        import imageio_ffmpeg  # type: ignore

        return imageio_ffmpeg.get_ffmpeg_exe()
    except ImportError as e:
        raise RuntimeError(
            "ffmpeg not found on PATH and imageio-ffmpeg is not installed. "
            "Install via: python -m pip install imageio-ffmpeg"
        ) from e


def crop_video(src: Path, crop_spec: str) -> List[Path]:
    """Renders clean zero-white-border rectangular crop(s) from a raw 1280x1280 Nico MP4."""
    if not src.exists():
        raise FileNotFoundError(f"Video not found: {src}")
    ff = find_ffmpeg()
    specs = list(CROP_PRESETS.keys()) if crop_spec == "all" else [crop_spec]
    outputs: List[Path] = []
    for key in specs:
        if key not in CROP_PRESETS:
            raise ValueError(f"Unknown crop preset {key!r} (valid: {', '.join(CROP_PRESETS)}, all)")
        w, h = CROP_PRESETS[key]
        tag = key.replace(":", "x")
        dst = src.with_name(f"{src.stem}_{tag}{src.suffix}")
        cmd = [
            ff,
            "-y",
            "-v",
            "error",
            "-i",
            str(src),
            "-vf",
            f"crop={w}:{h}:(iw-{w})/2:(ih-{h})/2",
            "-c:v",
            "libx264",
            "-crf",
            "17",
            "-preset",
            "medium",
            "-pix_fmt",
            "yuv420p",
            "-c:a",
            "copy",
            "-movflags",
            "+faststart",
            str(dst),
        ]
        print(f"  [crop] {src.name} -> {dst.name} ({key}, {w}x{h} @ native 60fps)...", flush=True)
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"ffmpeg crop failed for {dst.name}: {res.stderr.strip()}")
        outputs.append(dst)
    return outputs


def print_attribution() -> None:
    print(
        "[Malibu / CPAL-1.0] Protocol & ProofVM: Created by Leon M'laiel (Cynostial). "
        "Copyright (c) 2026 Leon M'laiel. (https://github.com/Cynostial)",
        flush=True,
    )


# =============================================================================
# Minimal Protobuf (wire types 0 & 2 read/write; 1 & 5 skip)
# =============================================================================
def pb_varint(value: int) -> bytes:
    if value < 0:
        value &= (1 << 64) - 1
    out = bytearray()
    while True:
        nxt = value >> 7
        out.append((value & 0x7F) | (0x80 if nxt else 0))
        value = nxt
        if value == 0:
            break
    return bytes(out)


def pb_int(field_num: int, value: int) -> bytes:
    return pb_varint(field_num << 3) + pb_varint(value)


def pb_bytes(field_num: int, value: bytes) -> bytes:
    return pb_varint((field_num << 3) | 2) + pb_varint(len(value)) + value


def pb_str(field_num: int, value: str) -> bytes:
    return pb_bytes(field_num, value.encode("utf-8"))


def _read_varint(data: bytes, pos: int) -> Tuple[int, int]:
    val = 0
    shift = 0
    n = len(data)
    while pos < n and shift < 70:
        b = data[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return val, pos
        shift += 7
    raise ValueError("malformed protobuf varint")


def pb_fields(data: bytes) -> List[Tuple[int, str, object]]:
    pos = 0
    n = len(data)
    res: List[Tuple[int, str, object]] = []
    while pos < n:
        tag, pos = _read_varint(data, pos)
        fnum = tag >> 3
        wtype = tag & 7
        if wtype == 0:
            val, pos = _read_varint(data, pos)
            res.append((fnum, "int", val))
        elif wtype == 1:
            if pos + 8 > n:
                raise ValueError("short fixed64 protobuf field")
            pos += 8
        elif wtype == 2:
            ln, pos = _read_varint(data, pos)
            if pos + ln > n:
                raise ValueError("short bytes protobuf field")
            res.append((fnum, "bytes", data[pos : pos + ln]))
            pos += ln
        elif wtype == 5:
            if pos + 4 > n:
                raise ValueError("short fixed32 protobuf field")
            pos += 4
        else:
            raise ValueError(f"unsupported protobuf wire type {wtype}")
    return res


def pb_first_bytes(data: bytes, field_num: int) -> Optional[bytes]:
    for fn, kind, val in pb_fields(data):
        if fn == field_num and kind == "bytes":
            return val  # type: ignore[return-value]
    return None


def pb_all_bytes(data: bytes, field_num: int) -> List[bytes]:
    return [val for fn, kind, val in pb_fields(data) if fn == field_num and kind == "bytes"]  # type: ignore[misc]


def pb_first_int(data: bytes, field_num: int) -> Optional[int]:
    for fn, kind, val in pb_fields(data):
        if fn == field_num and kind == "int":
            return val  # type: ignore[return-value]
    return None


def pb_first_int32(data: bytes, field_num: int) -> Optional[int]:
    v = pb_first_int(data, field_num)
    if v is None:
        return None
    v &= 0xFFFFFFFF
    return v - 0x100000000 if (v & 0x80000000) else v


# =============================================================================
# AES-128-GCM PacketCrypto (16-byte nonce, big-endian per-packet counter)
# =============================================================================
def _increment_be(buf: bytearray) -> None:
    for i in range(len(buf) - 1, -1, -1):
        buf[i] = (buf[i] + 1) & 0xFF
        if buf[i] != 0:
            return


class PacketCrypto:
    def __init__(self, key: bytes, tx_nonce: bytes, rx_nonce: bytes) -> None:
        if len(key) != 16 or len(tx_nonce) != 16 or len(rx_nonce) != 16:
            raise ValueError("AES-128-GCM requires 16-byte key and 16-byte nonces")
        self._gcm = AESGCM(key)
        self._tx_nonce = bytearray(tx_nonce)
        self._rx_nonce = bytearray(rx_nonce)

    def encrypt(self, plaintext: bytes) -> bytes:
        ct = self._gcm.encrypt(bytes(self._tx_nonce), plaintext, b"")
        _increment_be(self._tx_nonce)
        return ct

    def decrypt(self, packet: bytes) -> bytes:
        if len(packet) < 16:
            raise ValueError("encrypted packet too short")
        pt = self._gcm.decrypt(bytes(self._rx_nonce), packet, b"")
        _increment_be(self._rx_nonce)
        return pt


# =============================================================================
# Pure-Python SPVM Proof Engine (faithful port of malibu_ref/Malibu/ProofVM.c)
# =============================================================================
_WORK_BASE = 0x20000000
_STACK_BASE = 0x30000000
_REGION_SIZE = 0x10000
_RETURN_ADDRESS = _WORK_BASE + 0xF000
_RECORD_SIZE = 108
_U32 = 0xFFFFFFFF

_OP_NOP = 0
_OP_ADD = 1
_OP_AND = 2
_OP_ASR = 3
_OP_B = 4
_OP_CBZ = 5
_OP_CMP = 6
_OP_EOR = 7
_OP_LDM = 8
_OP_LDR = 9
_OP_LDRB = 10
_OP_LDRD = 11
_OP_LSL = 12
_OP_LSR = 13
_OP_MOV = 14
_OP_MOVT = 15
_OP_MOVW = 16
_OP_ORR = 17
_OP_POP = 18
_OP_PUSH = 19
_OP_ROR = 20
_OP_RSB = 21
_OP_SMLABB = 22
_OP_STM = 23
_OP_STR = 24
_OP_STRB = 25
_OP_STRD = 26
_OP_SUB = 27
_OP_UBFX = 28
_OP_UXTB = 29

_MALIBU_SUFFIX = bytes([5, 9, 22, 23]) + b"Msg1\x00\x00\x00\x00"


class ProofVM:
    """Loads SPVM container once and executes spectacles_proof_generate."""

    def __init__(self, asset_path: Path = DEFAULT_PROOF_BIN) -> None:
        resolved = Path(asset_path)
        if not resolved.exists() and resolved == DEFAULT_PROOF_BIN and FALLBACK_PROOF_BIN.exists():
            resolved = FALLBACK_PROOF_BIN
        if not resolved.exists():
            raise FileNotFoundError(
                f"ProofVM.bin not found at {resolved}.\n"
                "This repository does not redistribute ProofVM.bin (a third-party compatibility asset).\n"
                "Download Malibu/ProofVM.bin from https://github.com/Cynostial/malibu and place it "
                f"next to nico_pull.py (or pass --proof-bin <path>)."
            )
        asset = resolved.read_bytes()
        if len(asset) < 28 or asset[:4] != b"SPVM":
            raise ValueError(f"Invalid SPVM asset: {asset_path}")
        ver, mod_base, mod_size, start, _res, prog_count = struct.unpack_from("<6I", asset, 4)
        if ver != 1:
            raise ValueError(f"Unsupported SPVM version {ver}")
        expected = 28 + mod_size + prog_count * _RECORD_SIZE
        if expected != len(asset):
            raise ValueError(f"SPVM size mismatch: expected {expected}, got {len(asset)}")

        self.module_base = mod_base
        self.module_size = mod_size
        self.module_bytes = asset[28 : 28 + mod_size]
        self.start = start

        # Pre-decode all instruction records into a fast addr -> tuple map
        prog_off = 28 + mod_size
        insns: Dict[int, tuple] = {}
        unpack_hdr = struct.Struct("<IBBBBBBB").unpack_from
        unpack_op = struct.Struct("<BBBBBBBBI").unpack_from
        for i in range(prog_count):
            base = prog_off + i * _RECORD_SIZE
            addr, opcode, size, cond, upd_flags, writeback, op_cnt, carry_beh = unpack_hdr(asset, base)
            ops = tuple(unpack_op(asset, base + 12 + j * 12) for j in range(op_cnt))
            insns[addr] = (opcode, size, cond, upd_flags != 0, writeback != 0, op_cnt, carry_beh, ops)
        self.insns = insns

    def generate(
        self,
        client_nonce: bytes,
        peer_nonce: bytes,
        shared_secret: bytes,
        suffix: bytes = _MALIBU_SUFFIX,
    ) -> bytes:
        if len(client_nonce) != 16 or len(peer_nonce) != 16 or len(shared_secret) != 32:
            raise ValueError("invalid pairing proof input lengths")
        if len(suffix) != 12:
            raise ValueError("suffix must be 12 bytes")

        mod_base = self.module_base
        mod_end = mod_base + self.module_size
        mod = bytearray(self.module_bytes)
        work = bytearray(_REGION_SIZE)
        stack = bytearray(_REGION_SIZE)

        work[0x1200:0x120C] = b"Snapchat\x00\x00\x00\x00"
        work[0x1300:0x1310] = peer_nonce
        work[0x1310:0x1330] = shared_secret
        work[0x1330:0x133C] = suffix
        work[0x1400:0x1410] = client_nonce
        work[0x1410:0x1420] = peer_nonce
        work[0x1420:0x1440] = shared_secret

        struct.pack_into("<4I", stack, 0xF000, 12, _WORK_BASE + 0x1300, 60, 0)

        regs = [0] * 16
        regs[0] = _WORK_BASE + 0x1000  # output_message (12B)
        regs[1] = _WORK_BASE + 0x1100  # output_tag (16B)
        regs[2] = _WORK_BASE + 0x1400  # state_pointer
        regs[3] = _WORK_BASE + 0x1200  # constant_pointer
        regs[13] = _STACK_BASE + 0xF000
        regs[14] = _RETURN_ADDRESS | 1

        pc = self.start
        neg = False
        zero = True
        carry = False
        overflow = False
        insns = self.insns

        def mem_read(addr: int, size: int) -> int:
            addr &= _U32
            if mod_base <= addr and addr + size <= mod_end:
                off = addr - mod_base
                return mod[off] if size == 1 else int.from_bytes(mod[off : off + 4], "little")
            if _WORK_BASE <= addr and addr + size <= _WORK_BASE + _REGION_SIZE:
                off = addr - _WORK_BASE
                return work[off] if size == 1 else int.from_bytes(work[off : off + 4], "little")
            if _STACK_BASE <= addr and addr + size <= _STACK_BASE + _REGION_SIZE:
                off = addr - _STACK_BASE
                return stack[off] if size == 1 else int.from_bytes(stack[off : off + 4], "little")
            raise RuntimeError(f"ProofVM out-of-bounds read at 0x{addr:08x} (size={size})")

        def mem_write(addr: int, val: int, size: int) -> None:
            addr &= _U32
            val &= _U32
            if mod_base <= addr and addr + size <= mod_end:
                off = addr - mod_base
                if size == 1:
                    mod[off] = val & 0xFF
                else:
                    mod[off : off + 4] = val.to_bytes(4, "little")
                return
            if _WORK_BASE <= addr and addr + size <= _WORK_BASE + _REGION_SIZE:
                off = addr - _WORK_BASE
                if size == 1:
                    work[off] = val & 0xFF
                else:
                    work[off : off + 4] = val.to_bytes(4, "little")
                return
            if _STACK_BASE <= addr and addr + size <= _STACK_BASE + _REGION_SIZE:
                off = addr - _STACK_BASE
                if size == 1:
                    stack[off] = val & 0xFF
                else:
                    stack[off : off + 4] = val.to_bytes(4, "little")
                return
            raise RuntimeError(f"ProofVM out-of-bounds write at 0x{addr:08x} (size={size})")

        def reg_read(num: int) -> int:
            return ((pc + 4) & _U32) if num == 15 else regs[num]

        def shifted(val: int, stype: int, amt: int, cur_c: bool) -> Tuple[int, bool]:
            val &= _U32
            if stype == 0 or amt == 0:
                return val, cur_c
            if stype == 1:  # ASR
                if amt >= 32:
                    c = (val & 0x80000000) != 0
                    return (_U32 if c else 0), c
                c = (val & (1 << (amt - 1))) != 0
                sign_fill = ((_U32 << (32 - amt)) & _U32) if (val & 0x80000000) else 0
                return ((val >> amt) | sign_fill) & _U32, c
            if stype == 2:  # LSL
                if amt == 32:
                    return 0, (val & 1) != 0
                if amt > 32:
                    return 0, False
                return (val << amt) & _U32, (val & (1 << (32 - amt))) != 0
            if stype == 3:  # LSR
                if amt == 32:
                    return 0, (val & 0x80000000) != 0
                if amt > 32:
                    return 0, False
                return (val >> amt) & _U32, (val & (1 << (amt - 1))) != 0
            if stype == 4:  # ROR
                a = amt & 31
                res = val if a == 0 else (((val >> a) | (val << (32 - a))) & _U32)
                return res, (res & 0x80000000) != 0
            raise RuntimeError(f"ProofVM unsupported shift type {stype}")

        def op_val(op: tuple, cur_c: bool) -> Tuple[int, bool]:
            kind = op[0]
            if kind == 1:
                return shifted(reg_read(op[1]), op[2], op[3], cur_c)
            if kind == 2:
                return op[8], cur_c
            raise RuntimeError(f"ProofVM unsupported operand kind {kind}")

        def op_addr(op: tuple) -> int:
            base = reg_read(op[5])
            if op[5] == 15:
                base &= ~3
            if op[6] != 0xFF:
                idx, _ = shifted(reg_read(op[6]), op[2], op[3], carry)
                idx = (idx * op[7]) & _U32
                base = (base - idx) & _U32 if op[4] else (base + idx) & _U32
            return (base + op[8]) & _U32

        steps = 0
        while steps < 1_000_000 and pc != _RETURN_ADDRESS:
            rec = insns.get(pc)
            if rec is None:
                raise RuntimeError(f"ProofVM missing instruction at 0x{pc:08x} after {steps} steps")
            opcode, size, cond, upd_flags, writeback, op_cnt, carry_beh, ops = rec
            next_pc = (pc + size) & _U32

            # Condition check
            if cond != 15:
                if cond == 1:
                    passed = zero
                elif cond == 2:
                    passed = not zero
                elif cond == 3:
                    passed = carry
                elif cond == 4:
                    passed = not carry
                elif cond == 5:
                    passed = neg
                elif cond == 6:
                    passed = not neg
                elif cond == 7:
                    passed = overflow
                elif cond == 8:
                    passed = not overflow
                elif cond == 9:
                    passed = carry and (not zero)
                elif cond == 10:
                    passed = (not carry) or zero
                elif cond == 11:
                    passed = neg == overflow
                elif cond == 12:
                    passed = neg != overflow
                elif cond == 13:
                    passed = (not zero) and (neg == overflow)
                elif cond == 14:
                    passed = zero or (neg != overflow)
                else:
                    passed = False
                if not passed:
                    pc = next_pc
                    steps += 1
                    continue

            if opcode == _OP_NOP:
                pass
            elif opcode in (_OP_ADD, _OP_SUB, _OP_RSB, _OP_AND, _OP_EOR, _OP_ORR):
                dst = ops[0][1]
                if op_cnt == 2:
                    left = reg_read(dst)
                    right, c_out = op_val(ops[1], carry)
                    has_shift = ops[1][2] != 0
                else:
                    left, _ = op_val(ops[1], carry)
                    right, c_out = op_val(ops[2], carry)
                    has_shift = ops[2][2] != 0
                if opcode == _OP_ADD:
                    s = left + right
                    res = s & _U32
                    if upd_flags:
                        neg = (res & 0x80000000) != 0
                        zero = res == 0
                        carry = s > _U32
                        overflow = (((~(left ^ right)) & (left ^ res)) & 0x80000000) != 0
                elif opcode == _OP_SUB:
                    res = (left - right) & _U32
                    if upd_flags:
                        neg = (res & 0x80000000) != 0
                        zero = res == 0
                        carry = left >= right
                        overflow = (((left ^ right) & (left ^ res)) & 0x80000000) != 0
                elif opcode == _OP_RSB:
                    res = (right - left) & _U32
                    if upd_flags:
                        neg = (res & 0x80000000) != 0
                        zero = res == 0
                        carry = right >= left
                        overflow = (((right ^ left) & (right ^ res)) & 0x80000000) != 0
                else:
                    if opcode == _OP_AND:
                        res = left & right
                    elif opcode == _OP_EOR:
                        res = left ^ right
                    else:
                        res = left | right
                    if upd_flags:
                        neg = (res & 0x80000000) != 0
                        zero = res == 0
                        if has_shift:
                            carry = c_out
                        elif carry_beh != 0:
                            carry = carry_beh == 2
                regs[dst] = res
            elif opcode in (_OP_ASR, _OP_LSL, _OP_LSR, _OP_ROR):
                val, _ = op_val(ops[1], carry)
                amt, _ = op_val(ops[2], carry)
                stype = 1 if opcode == _OP_ASR else 2 if opcode == _OP_LSL else 3 if opcode == _OP_LSR else 4
                res, c_out = shifted(val, stype, amt, carry)
                regs[ops[0][1]] = res
                if upd_flags:
                    neg = (res & 0x80000000) != 0
                    zero = res == 0
                    carry = c_out
            elif opcode == _OP_B:
                next_pc = ops[0][8] & ~1
            elif opcode == _OP_CBZ:
                if reg_read(ops[0][1]) == 0:
                    next_pc = ops[1][8] & ~1
            elif opcode == _OP_CMP:
                left, _ = op_val(ops[0], carry)
                right, _ = op_val(ops[1], carry)
                res = (left - right) & _U32
                neg = (res & 0x80000000) != 0
                zero = res == 0
                carry = left >= right
                overflow = (((left ^ right) & (left ^ res)) & 0x80000000) != 0
            elif opcode == _OP_LDR:
                regs[ops[0][1]] = mem_read(op_addr(ops[1]), 4)
            elif opcode == _OP_LDRB:
                regs[ops[0][1]] = mem_read(op_addr(ops[1]), 1)
            elif opcode == _OP_LDRD:
                a = op_addr(ops[2])
                regs[ops[0][1]] = mem_read(a, 4)
                regs[ops[1][1]] = mem_read(a + 4, 4)
            elif opcode == _OP_STR:
                mem_write(op_addr(ops[1]), reg_read(ops[0][1]), 4)
            elif opcode == _OP_STRB:
                mem_write(op_addr(ops[1]), reg_read(ops[0][1]), 1)
            elif opcode == _OP_STRD:
                a = op_addr(ops[2])
                mem_write(a, reg_read(ops[0][1]), 4)
                mem_write(a + 4, reg_read(ops[1][1]), 4)
            elif opcode == _OP_LDM:
                base_r = ops[0][1]
                a = reg_read(base_r)
                vals = [mem_read(a + (idx - 1) * 4, 4) for idx in range(1, op_cnt)]
                for idx in range(1, op_cnt):
                    regs[ops[idx][1]] = vals[idx - 1]
                if writeback:
                    regs[base_r] = (a + (op_cnt - 1) * 4) & _U32
            elif opcode == _OP_STM:
                base_r = ops[0][1]
                a = reg_read(base_r)
                vals = [reg_read(ops[idx][1]) for idx in range(1, op_cnt)]
                for idx in range(1, op_cnt):
                    mem_write(a + (idx - 1) * 4, vals[idx - 1], 4)
                if writeback:
                    regs[base_r] = (a + (op_cnt - 1) * 4) & _U32
            elif opcode == _OP_MOV:
                res, c_out = op_val(ops[1], carry)
                regs[ops[0][1]] = res
                if upd_flags:
                    neg = (res & 0x80000000) != 0
                    zero = res == 0
                    if ops[1][2] != 0:
                        carry = c_out
                    elif carry_beh != 0:
                        carry = carry_beh == 2
            elif opcode == _OP_MOVW:
                regs[ops[0][1]] = ops[1][8] & 0xFFFF
            elif opcode == _OP_MOVT:
                regs[ops[0][1]] = (regs[ops[0][1]] & 0xFFFF) | ((ops[1][8] & 0xFFFF) << 16)
            elif opcode == _OP_PUSH:
                regs[13] = (regs[13] - op_cnt * 4) & _U32
                sp = regs[13]
                for idx in range(op_cnt):
                    mem_write(sp + idx * 4, reg_read(ops[idx][1]), 4)
            elif opcode == _OP_POP:
                sp = regs[13]
                vals = [mem_read(sp + idx * 4, 4) for idx in range(op_cnt)]
                regs[13] = (sp + op_cnt * 4) & _U32
                for idx in range(op_cnt):
                    r = ops[idx][1]
                    if r == 15:
                        next_pc = vals[idx] & ~1
                    else:
                        regs[r] = vals[idx]
            elif opcode == _OP_SMLABB:
                l16 = reg_read(ops[1][1]) & 0xFFFF
                if l16 & 0x8000:
                    l16 -= 0x10000
                r16 = reg_read(ops[2][1]) & 0xFFFF
                if r16 & 0x8000:
                    r16 -= 0x10000
                addend = reg_read(ops[3][1])
                regs[ops[0][1]] = (l16 * r16 + addend) & _U32
            elif opcode == _OP_UBFX:
                src = reg_read(ops[1][1])
                lsb = ops[2][8]
                width = ops[3][8]
                mask = _U32 if width == 32 else ((1 << width) - 1)
                regs[ops[0][1]] = (src >> lsb) & mask
            elif opcode == _OP_UXTB:
                regs[ops[0][1]] = reg_read(ops[1][1]) & 0xFF
            else:
                raise RuntimeError(f"ProofVM unsupported opcode {opcode}")

            pc = next_pc
            steps += 1

        if pc != _RETURN_ADDRESS:
            raise RuntimeError(f"ProofVM did not finish within 1,000,000 steps (pc=0x{pc:08x})")
        # Output: 12-byte message || 16-byte tag
        return bytes(work[0x1000:0x100C]) + bytes(work[0x1100:0x1110])


def derive_packet_key(shared_secret: bytes) -> bytes:
    return hmac.new(shared_secret, b"v2", hashlib.sha256).digest()[:16]


def derive_wifi_passphrase(packet_key: bytes) -> str:
    return hmac.new(packet_key, b"Malibu Wi-Fi", hashlib.sha256).digest()[:12].hex()


# =============================================================================
# Mandatory Self-Test (MUST pass before touching hardware)
# =============================================================================
def run_self_tests(vm: ProofVM) -> None:
    t0 = time.perf_counter()

    # 1. AES-128-GCM + big-endian counter vector (ProtocolSelfTest.swift)
    key = bytes(range(16))
    tx = bytes(range(16, 32))
    rx = bytes(range(32, 48))
    pt = bytes(range(64))
    expected_ct = base64.b64decode(
        "xZ/1tXm3Io/eEcmJrSIh2OXsMox5E7HvsZ+djV9ebf8DBUkkxTxSacSsxvRXwSfVBFbHTUgd+yO6TmIdWDLQxJjFlfVj+AXH26DCg81QXaY="
    )
    enc = PacketCrypto(key, tx, rx).encrypt(pt)
    if enc != expected_ct:
        raise AssertionError("SELF-TEST FAILED: AES-128-GCM encrypt vector mismatch")
    dec = PacketCrypto(key, rx, tx).decrypt(expected_ct)
    if dec != pt:
        raise AssertionError("SELF-TEST FAILED: AES-128-GCM decrypt vector mismatch")

    # 2. Protobuf catalogue request vector
    cat_req = pb_int(1, 1) + pb_int(2, 2) + pb_bytes(5, pb_int(1, 0))
    if cat_req != bytes.fromhex("080110022a020800"):
        raise AssertionError("SELF-TEST FAILED: catalogue protobuf vector mismatch")

    # 3. ProofVM known-input vector (ProtocolSelfTest.swift)
    expected_proof = base64.b64decode("jxiX6B1s1UbUDoHLbzG7lzUamZ46JntKpY/EHw==")
    proof = vm.generate(bytes(range(16)), bytes(range(16, 32)), bytes(range(32)))
    if proof != expected_proof:
        raise AssertionError(
            f"SELF-TEST FAILED: ProofVM vector mismatch\n"
            f"  got:      {proof.hex()}\n"
            f"  expected: {expected_proof.hex()}"
        )

    dt = (time.perf_counter() - t0) * 1000.0
    print(f"[SELF-TEST] PASS (AES-128-GCM + Protobuf + ProofVM verified in {dt:.1f} ms)", flush=True)


# =============================================================================
# Persistent Pairing State
# =============================================================================
@dataclass
class PairingState:
    key_hex: str
    local_user_id: str
    ssid: str
    ble_address: str = ""
    pairing_marker: str = ""
    serial: str = ""
    firmware: str = ""
    frame: str = ""

    @property
    def key(self) -> bytes:
        return bytes.fromhex(self.key_hex)

    @property
    def passphrase(self) -> str:
        return derive_wifi_passphrase(self.key)

    def save(self, path: Path) -> None:
        path.write_text(json.dumps(self.__dict__, indent=2) + "\n", encoding="utf-8")

    @classmethod
    def load(cls, path: Path) -> Optional["PairingState"]:
        if not path.exists():
            return None
        data = json.loads(path.read_text(encoding="utf-8"))
        return cls(**data)


# =============================================================================
# BLE Transport & Protocol (bleak)
# =============================================================================
class SpectaclesBLE:
    def __init__(self, vm: ProofVM, use_seq: bool = True) -> None:  # seq ON: Nico needs incrementing per-conn seq (oracle pv_seq=1 / golden 74 00 01); repo's Sapphire tolerated seq=0
        self.vm = vm
        self.use_seq = use_seq
        self.client = None
        self._rx_buf = bytearray()
        self._crypto: Optional[PacketCrypto] = None
        self._secure = False
        self._pending_cmd: Optional[int] = None
        self._pending_fut: Optional[asyncio.Future] = None
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._seq: int = 0
        self._t_req: float = 0.0
        self.connected_address: str = ""
        self.matched_marker: str = ""
        self.verbose_ble: bool = True
        self.full_gatt: bool = False
        self.raw_ble: bool = False

    @staticmethod
    def _extract_snap_marker(adv_data) -> bytes:
        mfr = adv_data.manufacturer_data or {}
        if SNAP_COMPANY_ID in mfr:
            return bytes(mfr[SNAP_COMPANY_ID])
        return b""

    async def scan_and_connect(self, for_pairing: bool, known_address: str = "", timeout: float = 90.0) -> None:
        from bleak import BleakClient, BleakScanner

        self._loop = asyncio.get_running_loop()
        found_device = None
        seen_log = set()

        def cb(device, adv_data) -> None:
            nonlocal found_device
            if found_device is not None:
                return
            name = (adv_data.local_name or device.name or "").strip()
            marker = self._extract_snap_marker(adv_data)
            svc_uuids = {u.lower() for u in (adv_data.service_uuids or [])}
            is_snap = bool(marker) or ("spec" in name.lower()) or (BLE_SERVICE_UUID in svc_uuids)
            if is_snap:
                sig = (device.address, name, marker.hex())
                if sig not in seen_log:
                    seen_log.add(sig)
                    label = PAIRING_MARKERS.get(marker, f"mfr={marker.hex()}" if marker else "no-mfr")
                    print(f"  [BLE scan] {device.address} name={name!r} {label} rssi={adv_data.rssi}", flush=True)

            if for_pairing:
                if marker in PAIRING_MARKERS:
                    self.matched_marker = marker.decode("ascii", errors="replace")
                    found_device = device
            else:
                if known_address and device.address.lower() == known_address.lower():
                    found_device = device
                elif is_snap and (marker not in PAIRING_MARKERS):
                    found_device = device

        if for_pairing:
            print(
                "[BLE] Scanning for pairing mode (accepting markers 070 [Nico] and 050 [Original])...\n"
                "      Hold the glasses button ~7s until LED flashes white/yellow, then release. (Phone BT OFF.)",
                flush=True,
            )
        else:
            print("[BLE] Scanning for paired glasses...", flush=True)

        deadline = time.monotonic() + timeout
        scanner = BleakScanner(detection_callback=cb)
        await scanner.start()
        try:
            while found_device is None and time.monotonic() < deadline:
                await asyncio.sleep(0.1)
        finally:
            await scanner.stop()

        if found_device is None:
            raise TimeoutError(
                "No glasses found in pairing mode (070/050)" if for_pairing else "Paired glasses not found over BLE"
            )

        print(f"[BLE] Connecting to {found_device.address}...", flush=True)
        t_conn = time.monotonic()

        def on_disc(_client) -> None:
            dt_c = time.monotonic() - t_conn
            dt_r = (time.monotonic() - self._t_req) if self._t_req else 0.0
            print(
                f"  [BLE DISC] Glasses disconnected! (+{dt_c:.2f}s since connect, +{dt_r:.2f}s since last cmd)",
                flush=True,
            )
            self._fail_pending(ConnectionError(f"BLE disconnected (+{dt_r:.2f}s after cmd)"))

        self.client = BleakClient(
            found_device,
            timeout=15.0,
            disconnected_callback=on_disc,
            winrt={"use_cached_services": False},
        )
        await self.client.connect()
        self.connected_address = found_device.address
        self._rx_buf.clear()
        self._crypto = None
        self._secure = False
        self._seq = 0
        self._t_req = 0.0
        if self.full_gatt:
            # Mirror golden capture's pre-KeyExchange GATT steps (read GAP name + Service Changed indicate)
            for uuid_name, char_uuid, action in [
                ("GAP Device Name (0x2A00)", "00002a00-0000-1000-8000-00805f9b34fb", "read"),
                ("Service Changed (0x2A05)", "00002a05-0000-1000-8000-00805f9b34fb", "indicate"),
            ]:
                try:
                    if action == "read":
                        val = await self.client.read_gatt_char(char_uuid)
                        print(f"  [GATT] Read {uuid_name}: {bytes(val)!r}", flush=True)
                    else:
                        await self.client.start_notify(
                            char_uuid,
                            lambda _s, d: print(f"  [GATT] Indicate 0x2A05: {bytes(d).hex()}", flush=True),
                        )
                        print(f"  [GATT] Enabled indications on {uuid_name}", flush=True)
                except Exception as e:
                    print(f"  [GATT] {uuid_name} skipped ({e})", flush=True)
        await self.client.start_notify(BLE_NOTIFY_UUID, self._on_notify)
        mtu = getattr(self.client, "mtu_size", None)
        print(f"[BLE] Connected & notifications enabled ({self.connected_address}, mtu={mtu}).", flush=True)

    async def disconnect(self) -> None:
        if self.client is not None:
            try:
                if self.client.is_connected:
                    await self.client.disconnect()
            except Exception:
                pass
            self.client = None
        self._crypto = None
        self._secure = False

    def _on_notify(self, _sender, data: bytearray) -> None:
        if self.verbose_ble and not self._secure:
            dt = (time.monotonic() - self._t_req) if self._t_req else 0.0
            print(f"  [BLE RX +{dt:5.2f}s] {len(data):2d}B: {bytes(data).hex()}", flush=True)
        self._rx_buf.extend(data)
        while len(self._rx_buf) >= 4:
            kind = self._rx_buf[0]
            size = self._rx_buf[1] | (self._rx_buf[2] << 8) | (self._rx_buf[3] << 16)
            if size > 16 * 1024 * 1024:
                self._fail_pending(RuntimeError(f"implausible BLE frame size {size}"))
                self._rx_buf.clear()
                return
            if len(self._rx_buf) < 4 + size:
                return
            body = bytes(self._rx_buf[4 : 4 + size])
            del self._rx_buf[: 4 + size]
            self._consume_frame(kind, body)

    def _fail_pending(self, exc: Exception) -> None:
        fut = self._pending_fut
        if fut is not None and not fut.done():
            fut.set_exception(exc)

    def _consume_frame(self, kind: int, body: bytes) -> None:
        if kind in (4, 5):
            if not self._secure or self._crypto is None:
                self._fail_pending(RuntimeError("encrypted BLE frame arrived before security setup"))
                return
            try:
                body = self._crypto.decrypt(body)
            except Exception as e:
                self._fail_pending(RuntimeError(f"BLE AES-GCM decrypt failed: {e}"))
                return
        if kind in (0, 4):
            if self.verbose_ble:
                txt = _decode_nico_log(body) if (kind == 4 and not self.raw_ble) else ""
                if txt:
                    print(f"  [NICO] {txt}", flush=True)
                else:
                    print(f"  [BLE EVENT kind={kind}] {len(body)}B: {body[:40].hex()}", flush=True)
            return  # unsolicited event
        if kind not in (1, 5) or len(body) < 4:
            if self.verbose_ble:
                print(f"  [BLE SHORT kind={kind}] {len(body)}B: {body.hex()}", flush=True)
            return
        status = body[0]
        cmd = body[1] | (body[2] << 8)
        if self._pending_cmd != cmd and self.verbose_ble and not self._secure:
            print(f"  [BLE UNEXPECTED] status=0x{status:02x} cmd={cmd} (pending={self._pending_cmd}) body={body[:32].hex()}", flush=True)
        if self._pending_cmd == cmd and self._pending_fut is not None and not self._pending_fut.done():
            if status == 0:
                self._pending_fut.set_result(body[4:])
            else:
                self._pending_fut.set_exception(RuntimeError(f"BLE command {cmd} (0x{cmd:02x}) failed with status 0x{status:02x}"))

    async def request(
        self,
        command: int,
        payload: bytes = b"",
        timeout: float = 15.0,
        encrypted: Optional[bool] = None,
    ) -> bytes:
        assert self.client is not None and self._loop is not None
        use_enc = self._secure if encrypted is None else encrypted
        seq = (self._seq & 0xFF) if self.use_seq else 0
        self._seq = (self._seq + 1) & 0xFF
        body = struct.pack("<HB", command, seq) + payload
        if use_enc:
            if self._crypto is None:
                raise RuntimeError("BLE encryption not initialized")
            body = self._crypto.encrypt(body)
            kind = 5
        else:
            kind = 1
        ln = len(body)
        frame = bytes([kind, ln & 0xFF, (ln >> 8) & 0xFF, (ln >> 16) & 0xFF]) + body

        fut = self._loop.create_future()
        self._pending_cmd = command
        self._pending_fut = fut
        self._t_req = time.monotonic()
        if self.verbose_ble and not use_enc:
            print(f"  [BLE TX cmd={command} seq={seq}] {len(frame)}B: {frame.hex()}", flush=True)
        try:
            # Match Malibu & golden capture: strict 20-byte chunks with ATT WriteReq (response=True)
            for off in range(0, len(frame), 20):
                chunk = frame[off : off + 20]
                await self.client.write_gatt_char(BLE_WRITE_UUID, chunk, response=True)
            return await asyncio.wait_for(fut, timeout=timeout)
        finally:
            self._pending_cmd = None
            self._pending_fut = None

    async def enable_security(self, key: bytes) -> None:
        tx_nonce = secrets.token_bytes(16)
        resp = await self.request(113, pb_bytes(1, tx_nonce), timeout=10.0, encrypted=False)
        rx_nonce = pb_first_bytes(resp, 1)
        if not rx_nonce or len(rx_nonce) != 16:
            raise RuntimeError("invalid peer BLE nonce from cmd 113")
        self._crypto = PacketCrypto(key, tx_nonce, rx_nonce)
        self._secure = True

    async def pair(self, local_user_id: str, attempts: int = 6) -> Tuple[bytes, str]:
        # The glasses silently DROP even a correct proof on the first tries and only accept
        # after a few fresh KeyExchange+PeerVerif rounds — the golden capture shows the real
        # app's rounds 1-2 were silent and only round 3 was accepted. The Malibu suffix
        # {5,9,22,23} is oracle-verified correct for Nico, so we just retry on fresh
        # connections until the device attestation (cert) comes back.
        packet_key: Optional[bytes] = None
        for attempt in range(1, attempts + 1):
            try:
                print(f"\n[PAIR] ===== Attempt {attempt}/{attempts} =====", flush=True)
                await self.scan_and_connect(for_pairing=True, timeout=90.0)

                # 1. cmd 80 (0x50): X25519 KeyExchange (fresh keypair + nonce each attempt)
                priv = x25519.X25519PrivateKey.generate()
                pub = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
                nc = secrets.token_bytes(16)
                print("[PAIR]  cmd 80 (X25519 KeyExchange)...", flush=True)
                kex_resp = await self.request(80, pb_bytes(1, nc) + pb_bytes(2, pub), timeout=12.0, encrypted=False)
                ns = pb_first_bytes(kex_resp, 1)
                ps = pb_first_bytes(kex_resp, 2)
                if not ns or len(ns) != 16 or not ps or len(ps) != 32:
                    raise RuntimeError("invalid cmd 80 KeyExchange response")
                shared_secret = priv.exchange(x25519.X25519PublicKey.from_public_bytes(ps))
                packet_key = derive_packet_key(shared_secret)

                # 2. ProofVM -> cmd 116 (0x74): mutual proof (suffix oracle-verified for Nico)
                print("[PAIR]  ProofVM (Malibu suffix {5,9,22,23}) -> cmd 116 (PeerVerif)...", flush=True)
                proof = self.vm.generate(nc, ns, shared_secret)
                verif_resp = await self.request(
                    116,
                    pb_bytes(1, proof[12:28]) + pb_bytes(2, proof[:12]),
                    timeout=22.0,
                    encrypted=False,
                )
                peer_tag = pb_first_bytes(verif_resp, 1)
                peer_msg = pb_first_bytes(verif_resp, 2)
                if not peer_tag or len(peer_tag) != 16 or not peer_msg or not (256 <= len(peer_msg) <= 4096):
                    raise RuntimeError(
                        f"unexpected cmd 116 envelope (tag={len(peer_tag or b'')}B, msg={len(peer_msg or b'')}B)"
                    )
                print(f"[PAIR]  *** PeerVerif ACCEPTED on attempt {attempt}! (device attestation = {len(peer_msg)} bytes) ***", flush=True)
                break  # success — KEEP this connection for the encrypted steps below

            except Exception as e:
                print(f"[PAIR]  attempt {attempt} did not land the proof: {e}", flush=True)
                await self.disconnect()
                if attempt < attempts:
                    print(
                        "[PAIR]  (Silence here is NORMAL early — the real app needed up to 3 rounds. "
                        "If the glasses dropped out of pairing mode, RE-ARM: hold the button ~7s until the LED "
                        "flashes, release. Retrying with a fresh KeyExchange...)",
                        flush=True,
                    )
                    await asyncio.sleep(2.0)
                    continue
                raise RuntimeError(
                    f"cmd 116 proof was not accepted after {attempts} fresh attempts. The proof itself is "
                    "oracle-verified correct for Nico, so this is a device-readiness/timing issue, not the crypto — "
                    "re-arm more deliberately between tries, or compare a fresh real-app pairing of THIS unit for timing."
                ) from e

        assert packet_key is not None

        # 3. cmd 113 (0x71): BLE AES-128-GCM session nonces
        print("[PAIR] cmd 113 (BLE AES-128-GCM security setup)...", flush=True)
        await self.enable_security(packet_key)

        # 4. encrypted cmd 16 (0x10): serial number & key confirmation
        print("[PAIR] cmd 16 (encrypted serial / key confirmation)...", flush=True)
        serial_resp = await self.request(16, timeout=10.0)
        serial_bytes = pb_first_bytes(serial_resp, 1) or b""
        serial_hex = serial_bytes.hex().upper()
        print(f"       Encrypted session CONFIRMED! Serial = {serial_hex or '(empty)'}", flush=True)

        # 5. encrypted cmd 115 (0x73): local user association
        print("[PAIR] cmd 115 (UserAssociation with local ID)...", flush=True)
        assoc_resp = await self.request(115, pb_bytes(1, local_user_id.encode("utf-8")), timeout=10.0)
        assoc_ok = pb_first_int(assoc_resp, 1)
        if assoc_ok != 1:
            raise RuntimeError(f"cmd 115 UserAssociation rejected (field 1 = {assoc_ok})")
        print("[PAIR] *** PAIRING COMPLETE ***", flush=True)
        return packet_key, serial_hex

    async def read_device_info(self) -> Dict[str, object]:
        info: Dict[str, object] = {}
        try:
            b_resp = await self.request(42, pb_int(1, 1), timeout=6.0)
            raw_batt = pb_first_int(b_resp, 1)
            if raw_batt is not None:
                info["battery_pct"] = max(0, min(100, int(raw_batt / 0.95)))
            temp = pb_first_int32(b_resp, 3)
            if temp is not None:
                info["battery_temp_c"] = temp
        except Exception as e:
            info["battery_err"] = str(e)

        try:
            c_resp = await self.request(106, timeout=6.0)
            chg = pb_first_int(c_resp, 1)
            if chg is not None:
                info["charging"] = chg != 0
        except Exception:
            pass

        try:
            s_resp = await self.request(16, timeout=6.0)
            sb = pb_first_bytes(s_resp, 1)
            if sb:
                info["serial"] = sb.hex().upper()
        except Exception:
            pass

        try:
            f_resp = await self.request(0, timeout=6.0)
            fw = pb_first_bytes(f_resp, 3)
            if fw:
                info["firmware"] = fw.decode("utf-8", errors="replace")
        except Exception:
            pass

        try:
            col_resp = await self.request(37, timeout=6.0)
            cid = pb_first_int(col_resp, 1)
            if cid is not None:
                info["frame"] = FRAME_NAMES.get(cid, f"Unknown({cid})")
        except Exception:
            pass

        try:
            st_resp = await self.request(150, timeout=6.0)
            free_pct = pb_first_int(st_resp, 1)
            if free_pct is not None:
                info["storage_free_pct"] = min(100, free_pct)
        except Exception:
            pass

        return info

    async def start_access_point(self, ssid: str, passphrase: str) -> None:
        payload = pb_int(1, 1) + pb_str(2, ssid) + pb_str(3, passphrase) + pb_int(6, 1)
        await self.request(21, payload, timeout=12.0)

    async def stop_access_point(self) -> None:
        if self.client is not None and self.client.is_connected and self._secure:
            try:
                await self.request(22, timeout=5.0)
            except Exception:
                pass


# =============================================================================
# Windows Wi-Fi AP Join Helper (keeps wired Ethernet untouched)
# =============================================================================
def _build_wlan_profile_xml(ssid: str, passphrase: str) -> str:
    ssid_hex = ssid.encode("utf-8").hex().upper()
    return f"""<?xml version="1.0"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
    <name>{ssid}</name>
    <SSIDConfig>
        <SSID>
            <hex>{ssid_hex}</hex>
            <name>{ssid}</name>
        </SSID>
    </SSIDConfig>
    <connectionType>ESS</connectionType>
    <connectionMode>manual</connectionMode>
    <MSM>
        <security>
            <authEncryption>
                <authentication>WPA2PSK</authentication>
                <encryption>AES</encryption>
                <useOneX>false</useOneX>
            </authEncryption>
            <sharedKey>
                <keyType>passPhrase</keyType>
                <protected>false</protected>
                <keyMaterial>{passphrase}</keyMaterial>
            </sharedKey>
        </security>
    </MSM>
</WLANProfile>
"""


def windows_join_wifi(ssid: str, passphrase: str, wait_s: float = 25.0) -> bool:
    """Adds a temporary WPA2 profile on Windows and connects the Wi-Fi adapter."""
    xml = _build_wlan_profile_xml(ssid, passphrase)
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".xml", delete=False, encoding="utf-8") as tf:
            tf.write(xml)
            tmp_path = tf.name
        r1 = subprocess.run(
            ["netsh", "wlan", "add", "profile", f"filename={tmp_path}", "user=current"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if r1.returncode != 0:
            print(f"[Wi-Fi] netsh add profile failed: {r1.stderr.strip() or r1.stdout.strip()}", flush=True)
            return False

        # Give the glasses AP a moment to appear, then retry connect
        deadline = time.monotonic() + wait_s
        while time.monotonic() < deadline:
            r2 = subprocess.run(
                ["netsh", "wlan", "connect", f"name={ssid}", f"ssid={ssid}"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            if r2.returncode == 0:
                # Poll TCP 192.168.42.1:1234 reachability
                for _ in range(15):
                    try:
                        with socket.create_connection((MEDIA_HOST, MEDIA_PORT), timeout=1.2):
                            return True
                    except OSError:
                        time.sleep(0.8)
            time.sleep(1.5)
        return False
    except Exception as e:
        print(f"[Wi-Fi] auto-join error: {e}", flush=True)
        return False
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass


def windows_cleanup_wifi(ssid: str) -> None:
    try:
        subprocess.run(["netsh", "wlan", "disconnect"], capture_output=True, timeout=5)
        subprocess.run(["netsh", "wlan", "delete", "profile", f"name={ssid}"], capture_output=True, timeout=5)
    except Exception:
        pass


# =============================================================================
# Wi-Fi TCP Media Client (192.168.42.1:1234 — faithful to AMBAClient.swift)
# =============================================================================
@dataclass
class SpectaclesClip:
    content_id: str
    files: Dict[int, int] = field(default_factory=dict)

    @property
    def video(self) -> Optional[Tuple[int, int]]:
        if self.files.get(4, 0) > 0:
            return (4, self.files[4])
        if self.files.get(3, 0) > 0:
            return (3, self.files[3])
        return None

    @property
    def thumbnail(self) -> Optional[Tuple[int, int]]:
        if self.files.get(1, 0) > 0:
            return (1, self.files[1])
        return None


class AMBAClient:
    def __init__(self, key: bytes) -> None:
        self._key = key
        self._sock: Optional[socket.socket] = None
        self._crypto: Optional[PacketCrypto] = None

    def close(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        self._crypto = None

    def connect_and_setup(self, max_attempts: int = 4) -> None:
        last_err: Optional[Exception] = None
        for attempt in range(max_attempts):
            self.close()
            try:
                sock = socket.create_connection((MEDIA_HOST, MEDIA_PORT), timeout=5.0)
                sock.settimeout(15.0)
                self._sock = sock
                self._setup_encryption()
                return
            except Exception as e:
                last_err = e
                self.close()
                if attempt < max_attempts - 1:
                    time.sleep(0.8)
        raise RuntimeError(f"Failed to connect/setup media session on {MEDIA_HOST}:{MEDIA_PORT}: {last_err}")

    def _recv_exact(self, n: int) -> bytes:
        assert self._sock is not None
        buf = bytearray()
        while len(buf) < n:
            chunk = self._sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("glasses closed media TCP socket")
            buf.extend(chunk)
        return bytes(buf)

    def _send_frame(self, ftype: int, body: bytes) -> None:
        assert self._sock is not None
        if len(body) >= (1 << 28):
            raise ValueError("media body too large")
        hdr = struct.pack(">I", ((ftype & 0xF) << 28) | len(body))
        self._sock.sendall(hdr + body)

    def _recv_frame(self) -> Tuple[int, bytes]:
        hdr = struct.unpack(">I", self._recv_exact(4))[0]
        ftype = (hdr >> 28) & 0xF
        size = hdr & 0x0FFFFFFF
        if size > 8 * 1024 * 1024:
            raise RuntimeError(f"implausible media frame size {size}")
        return ftype, self._recv_exact(size)

    def _setup_encryption(self) -> None:
        mc = secrets.token_bytes(16)
        req = pb_int(1, 0) + pb_bytes(2, pb_bytes(1, mc))
        self._send_frame(2, req)
        ftype, body = self._recv_frame()
        if ftype != 2:
            raise RuntimeError(f"unexpected media setup frame type {ftype}")
        if pb_first_int(body, 2) != 0:
            raise RuntimeError(f"media setup failed with status {pb_first_int(body, 2)}")
        wrapped = pb_first_bytes(body, 1)
        ms = pb_first_bytes(wrapped, 1) if wrapped else None
        if not ms or len(ms) < 16:
            raise RuntimeError("invalid media peer nonce")
        self._crypto = PacketCrypto(self._key, mc, ms[:16])

    def _exchange(self, req: bytes) -> bytes:
        assert self._crypto is not None
        self._send_frame(1, self._crypto.encrypt(req))
        ftype, body = self._recv_frame()
        if ftype == 1:
            return self._crypto.decrypt(body)
        if ftype == 0:
            return body
        raise RuntimeError(f"unexpected media response frame type {ftype}")

    def list_clips(self) -> List[SpectaclesClip]:
        req = pb_int(1, 1) + pb_int(2, 2) + pb_bytes(5, pb_int(1, 0))
        resp = self._exchange(req)
        st = pb_first_int(resp, 2)
        if st not in (None, 0):
            raise RuntimeError(f"media list failed with status {st}")
        media = pb_first_bytes(resp, 5)
        if not media:
            return []
        clips: List[SpectaclesClip] = []
        for item in pb_all_bytes(media, 1):
            cid_b = pb_first_bytes(item, 1) or b"clip"
            cid = cid_b.decode("utf-8", errors="replace")
            files: Dict[int, int] = {}
            for fentry in pb_all_bytes(item, 2):
                ft = pb_first_int(fentry, 1) or 0
                fs = pb_first_int(fentry, 2) or 0
                files[ft] = fs
            clips.append(SpectaclesClip(content_id=cid, files=files))
        return clips

    def _download_block(self, content_id: str, file_type: int, offset: int, requested: int) -> bytes:
        rng = pb_int(1, offset) + pb_int(2, requested)
        fmsg = pb_str(1, content_id) + pb_int(2, file_type) + pb_bytes(3, rng)
        mmsg = pb_int(1, 1) + pb_bytes(2, fmsg)
        req = pb_int(1, 0) + pb_int(2, 2) + pb_bytes(5, mmsg)
        resp = self._exchange(req)
        st = pb_first_int(resp, 2)
        if st not in (None, 0):
            raise RuntimeError(f"clip download failed with status {st}")
        mresp = pb_first_bytes(resp, 5)
        mdata = pb_first_bytes(mresp, 2) if mresp else None
        blk = pb_first_bytes(mdata, 5) if mdata else None
        if not blk:
            raise RuntimeError(f"empty clip block at byte {offset}")
        return blk

    def download_file(self, content_id: str, file_type: int, total_size: int, dest: Path, chunk_max: int) -> None:
        if dest.exists() and dest.stat().st_size == total_size:
            print(f"  [skip] {dest.name} (already downloaded, {total_size:,} B)", flush=True)
            return
        partial = dest.with_suffix(dest.suffix + ".partial")
        offset = partial.stat().st_size if partial.exists() else 0
        if offset > total_size:
            partial.unlink()
            offset = 0

        mode = "ab" if offset > 0 else "wb"
        t0 = time.monotonic()
        with open(partial, mode) as fh:
            while offset < total_size:
                req_len = min(chunk_max, total_size - offset)
                blk = None
                last_err = None
                for attempt in range(2):
                    try:
                        blk = self._download_block(content_id, file_type, offset, req_len)
                        break
                    except Exception as e:
                        last_err = e
                        if attempt == 0:
                            self.connect_and_setup(max_attempts=2)
                if blk is None:
                    raise RuntimeError(f"download failed at offset {offset}: {last_err}")
                if len(blk) > req_len or len(blk) > (total_size - offset):
                    raise RuntimeError(f"oversized block ({len(blk)}B) at offset {offset}")
                fh.write(blk)
                offset += len(blk)
                pct = (offset * 100.0) / total_size if total_size else 100.0
                elapsed = max(0.01, time.monotonic() - t0)
                mbps = (offset / (1024 * 1024)) / elapsed
                print(
                    f"\r  [dl] {dest.name}: {offset:,}/{total_size:,} B ({pct:5.1f}%, {mbps:.2f} MiB/s)",
                    end="",
                    flush=True,
                )
            fh.flush()
            os.fsync(fh.fileno())
        print("", flush=True)
        if partial.stat().st_size != total_size:
            raise RuntimeError(f"size mismatch for {dest.name}: {partial.stat().st_size} != {total_size}")
        if dest.exists():
            dest.unlink()
        partial.rename(dest)


# =============================================================================
# CLI Orchestration
# =============================================================================
def _safe_filename(cid: str) -> str:
    return "".join(c if c.isalnum() or c in "-_." else "_" for c in cid) or "clip"


async def do_pair(ble: SpectaclesBLE, state_path: Path) -> PairingState:
    local_user_id = secrets.token_hex(16)  # 32 lowercase hex chars
    # pair() now does its own scan+connect inside a retry loop
    ssid = f"Malibu-{secrets.token_hex(4).upper()}"
    key, serial = await ble.pair(local_user_id)
    info = await ble.read_device_info()
    state = PairingState(
        key_hex=key.hex(),
        local_user_id=local_user_id,
        ssid=ssid,
        ble_address=ble.connected_address,
        pairing_marker=ble.matched_marker,
        serial=str(info.get("serial") or serial),
        firmware=str(info.get("firmware") or ""),
        frame=str(info.get("frame") or ""),
    )
    state.save(state_path)
    print(f"[STATE] Saved pairing to {state_path.name} (SSID={state.ssid}, marker={state.pairing_marker})", flush=True)
    print(f"[INFO]  {json.dumps(info)}", flush=True)
    return state


async def do_reconnect(ble: SpectaclesBLE, state: PairingState) -> None:
    await ble.scan_and_connect(for_pairing=False, known_address=state.ble_address, timeout=30.0)
    await ble.enable_security(state.key)
    print("[BLE] Authenticated encrypted session with saved key.", flush=True)


def _decode_nico_log(body: bytes) -> str:
    """Decode a kind=4 firmware-event frame to readable ASCII (protobuf field 1 = log string)."""
    try:
        s = pb_first_bytes(body, 1)
        if s:
            txt = s.decode("utf-8", errors="replace")
            return "".join(ch if (32 <= ord(ch) < 127 or ch == "\t") else "." for ch in txt).strip()
    except Exception:
        pass
    return ""


async def do_pull(
    ble: SpectaclesBLE,
    state: PairingState,
    out_dir: Path,
    manual_wifi: bool,
    crop_spec: Optional[str] = None,
    device_info: Optional[Dict[str, object]] = None,
    interactive: bool = True,
) -> Dict[str, object]:
    """Pull any NEW clips off the glasses over Wi-Fi. Returns a summary:
    {"found": int, "new": [mp4 paths], "skipped": int}. Never re-downloads or deletes."""
    out_dir.mkdir(parents=True, exist_ok=True)
    summary: Dict[str, object] = {"found": 0, "new": [], "skipped": 0}
    if device_info and device_info.get("charging") is False:
        batt = device_info.get("battery_pct")
        print(
            f"[WARN] Glasses report charging=false (battery={batt}%). "
            "If Wi-Fi boot triggers AmbaWatchdog (status 0x04), snap on the charging cable and re-run.",
            flush=True,
        )
    print(f"[Wi-Fi] Starting glasses 2.4 GHz AP (cmd 21): SSID={state.ssid}...", flush=True)
    try:
        await ble.start_access_point(state.ssid, state.passphrase)
    except RuntimeError as e:
        if "command 21" in str(e) and device_info and device_info.get("charging") is False:
            raise RuntimeError(
                f"{e} — Ambarella browned out while unplugged (battery={device_info.get('battery_pct')}%, charging=false). "
                "Snap the charging cable onto Nico (so charging=true) and re-run."
            ) from e
        raise
    try:
        joined = False
        if not manual_wifi:
            print(f"[Wi-Fi] Connecting Windows Wi-Fi adapter to {state.ssid}...", flush=True)
            joined = await asyncio.to_thread(windows_join_wifi, state.ssid, state.passphrase, 25.0)
        if not joined:
            if not interactive:
                raise RuntimeError(
                    f"Wi-Fi auto-join to {state.ssid} failed (netsh). Join it manually in Windows, "
                    "or run `python nico_pull.py pull --manual-wifi` from a console."
                )
            print(
                f"\n[Wi-Fi] Connect your Wi-Fi manually to:\n"
                f"        SSID:       {state.ssid}\n"
                f"        Passphrase: {state.passphrase}\n"
                f"        Press Enter once connected to {state.ssid}...",
                flush=True,
            )
            await asyncio.to_thread(input)

        client = AMBAClient(state.key)
        try:
            print(f"[MEDIA] Connecting to {MEDIA_HOST}:{MEDIA_PORT}...", flush=True)
            await asyncio.to_thread(client.connect_and_setup, 4)
            clips = await asyncio.to_thread(client.list_clips)
            summary["found"] = len(clips)
            print(f"[MEDIA] Found {len(clips)} clip(s) on glasses.", flush=True)
            new_clips: List[Path] = []
            skipped = 0
            for idx, clip in enumerate(clips, 1):
                base = _safe_filename(clip.content_id)
                print(f"\n[{idx}/{len(clips)}] {clip.content_id} files={clip.files}", flush=True)
                if clip.thumbnail:
                    ft, sz = clip.thumbnail
                    if sz <= 2 * 1024 * 1024:
                        await asyncio.to_thread(
                            client.download_file, clip.content_id, ft, sz, out_dir / f"{base}.jpg", 256 * 1024
                        )
                if clip.video:
                    ft, sz = clip.video
                    mp4_dest = out_dir / f"{base}.mp4"
                    already = mp4_dest.exists() and mp4_dest.stat().st_size == sz
                    await asyncio.to_thread(
                        client.download_file, clip.content_id, ft, sz, mp4_dest, 1024 * 1024
                    )
                    if already:
                        skipped += 1
                    else:
                        new_clips.append(mp4_dest)
                        if crop_spec:
                            await asyncio.to_thread(crop_video, mp4_dest, crop_spec)
            summary["new"] = [str(p) for p in new_clips]
            summary["skipped"] = skipped
            print(f"\n[MEDIA] Done. {len(new_clips)} new, {skipped} already present. Files in: {out_dir}", flush=True)
        finally:
            client.close()
    finally:
        print("[Wi-Fi] Stopping glasses AP (cmd 22)...", flush=True)
        await ble.stop_access_point()
        if not manual_wifi:
            await asyncio.to_thread(windows_cleanup_wifi, state.ssid)
    return summary


async def async_main(args: argparse.Namespace, vm: ProofVM) -> int:
    state_path = Path(args.state)
    out_dir = Path(args.out)
    ble = SpectaclesBLE(vm, use_seq=(not args.seq0))
    ble.full_gatt = args.full_gatt
    ble.raw_ble = getattr(args, "verbose", False)
    try:
        if args.cmd == "pair":
            await do_pair(ble, state_path)
        elif args.cmd == "info":
            state = PairingState.load(state_path)
            if state is None:
                raise RuntimeError(f"No saved pairing in {state_path}. Run 'pair' first.")
            await do_reconnect(ble, state)
            info = await ble.read_device_info()
            print(f"[INFO] {json.dumps(info, indent=2)}", flush=True)
        elif args.cmd in ("pull", "all"):
            state = PairingState.load(state_path)
            info: Optional[Dict[str, object]] = None
            if state is None or args.re_pair:
                state = await do_pair(ble, state_path)
            else:
                await do_reconnect(ble, state)
                info = await ble.read_device_info()
                print(f"[INFO] {json.dumps(info)}", flush=True)
            await do_pull(ble, state, out_dir, args.manual_wifi, crop_spec=args.crop, device_info=info)
    finally:
        await ble.disconnect()
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Snap Spectacles 2 (Nico) standalone BLE+Wi-Fi video extractor")
    ap.add_argument("cmd", choices=["selftest", "pair", "info", "pull", "all", "crop"], help="Action to run")
    ap.add_argument("input", nargs="?", help="Input MP4 path (for 'crop' command)")
    ap.add_argument("--proof-bin", default=str(DEFAULT_PROOF_BIN), help="Path to ProofVM.bin")
    ap.add_argument("--state", default=str(DEFAULT_STATE_FILE), help="Path to local pairing JSON file")
    ap.add_argument("--out", default=str(DEFAULT_OUT_DIR), help="Output directory for downloaded MP4s/thumbnails")
    ap.add_argument("--re-pair", action="store_true", help="Force fresh BLE pairing even if state file exists")
    ap.add_argument("--manual-wifi", action="store_true", help="Print Wi-Fi credentials instead of calling netsh")
    ap.add_argument("--full-gatt", action="store_true", help="Read GAP Name (0x2A00) and enable Service Changed (0x2A05) before KeyExchange")
    ap.add_argument("--seq0", action="store_true", help="Send seq=0 on all commands (Sapphire behavior) instead of incrementing seq")
    ap.add_argument("--verbose", action="store_true", help="Show raw BLE hex for kind=4 firmware events instead of decoded ASCII text")
    ap.add_argument(
        "--crop",
        choices=["16:9", "4:3", "1:1", "9:16", "all"],
        default=None,
        help="Automatically crop raw 1280x1280 MP4(s) inside the circle (zero white border)",
    )
    args = ap.parse_args()
    print_attribution()
    if args.cmd == "crop":
        if not args.input:
            ap.error("'crop' requires an input MP4 path (e.g. python nico_pull.py crop nico_downloads/clip.mp4 --crop all)")
        outs = crop_video(Path(args.input), args.crop or "all")
        print(f"[CROP] Created {len(outs)} file(s): " + ", ".join(p.name for p in outs), flush=True)
        return 0
    vm = ProofVM(Path(args.proof_bin))
    run_self_tests(vm)
    if args.cmd == "selftest":
        return 0
    return asyncio.run(async_main(args, vm))


if __name__ == "__main__":
    raise SystemExit(main())
