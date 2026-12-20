#!/usr/bin/env python3
"""
linux_bluez_oracle.py — Self-contained Linux BlueZ Fake-Glasses BLE Peripheral Oracle.

Broadcasts a SINGLE connectable ADV_IND matching a real Spectacles 2 ("Nico") in pairing mode:
  - Flags: 0x06
  - Manufacturer Data: 0x03C2 + b"070" (or --marker 050)
  - Local Name: "😎 Specs" (or --name)
  - Service UUID: 0xFE45 (0000fe45-0000-1000-8000-00805f9b34fb)
  - GATT Write:  6e400002-b5a3-f393-e0a9-e50e24dcca9e (write + write-without-response)
  - GATT Notify: 6e400003-b5a3-f393-e0a9-e50e24dcca9e (notify)

When stock, UNROOTED Snapchat (iPhone or Android) connects:
  1. Receives cmd 80 (KeyExchange: Nc, Pc)
  2. Replies with our Ns + Ps (using our X25519 private key -> we KNOW S!)
  3. Receives genuine cmd 116 (PeerVerif: field1, field2) in plaintext
  4. Prints & saves ground-truth (Nc, Pc, Ns, Ps, S, pv_seq, pv_f1, pv_f2) to oracle_capture.json

Dependencies on Linux (Ubuntu/Debian):
  sudo apt install -y python3-dbus python3-gi python3-cryptography bluez
Run (with root/bluetooth group):
  sudo python3 linux_bluez_oracle.py --adapter hci0 --marker 070
"""

from __future__ import annotations

import argparse
import json
import secrets
import sys
import time
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import dbus
import dbus.exceptions
import dbus.mainloop.glib
import dbus.service
from gi.repository import GLib

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import x25519

BLUEZ_SERVICE = "org.bluez"
ADAPTER_IFACE = "org.bluez.Adapter1"
DBUS_OM_IFACE = "org.freedesktop.DBus.ObjectManager"
DBUS_PROP_IFACE = "org.freedesktop.DBus.Properties"
LE_ADV_MGR_IFACE = "org.bluez.LEAdvertisingManager1"
LE_ADV_IFACE = "org.bluez.LEAdvertisement1"
GATT_MGR_IFACE = "org.bluez.GattManager1"
GATT_SVC_IFACE = "org.bluez.GattService1"
GATT_CHRC_IFACE = "org.bluez.GattCharacteristic1"

SNAP_COMPANY_ID = 0x03C2
BLE_SERVICE_UUID = "0000fe45-0000-1000-8000-00805f9b34fb"
BLE_WRITE_UUID = "6e400002-b5a3-f393-e0a9-e50e24dcca9e"
BLE_NOTIFY_UUID = "6e400003-b5a3-f393-e0a9-e50e24dcca9e"

OUT_FILE = Path(__file__).resolve().parent / "oracle_capture.json"


# ---- Minimal Protobuf helpers (self-contained) ----
def pb_varint(v: int) -> bytes:
    out = bytearray()
    while True:
        nxt = v >> 7
        out.append((v & 0x7F) | (0x80 if nxt else 0))
        v = nxt
        if v == 0:
            break
    return bytes(out)


def pb_bytes(field_num: int, val: bytes) -> bytes:
    return pb_varint((field_num << 3) | 2) + pb_varint(len(val)) + val


def pb_first_bytes(data: bytes, field_num: int) -> Optional[bytes]:
    pos, n = 0, len(data)
    while pos < n:
        tag = 0
        shift = 0
        while pos < n:
            b = data[pos]
            pos += 1
            tag |= (b & 0x7F) << shift
            if not (b & 0x80):
                break
            shift += 7
        fnum, wtype = tag >> 3, tag & 7
        if wtype == 0:
            while pos < n and (data[pos] & 0x80):
                pos += 1
            pos += 1
        elif wtype == 1:
            pos += 8
        elif wtype == 2:
            ln = 0
            shift = 0
            while pos < n:
                b = data[pos]
                pos += 1
                ln |= (b & 0x7F) << shift
                if not (b & 0x80):
                    break
                shift += 7
            val = data[pos : pos + ln]
            pos += ln
            if fnum == field_num:
                return val
        elif wtype == 5:
            pos += 4
        else:
            break
    return None


# ---- BlueZ LE Advertisement ----
class SpecsAdvertisement(dbus.service.Object):
    PATH = "/com/nicohack/advertisement0"

    def __init__(self, bus: dbus.SystemBus, marker: bytes, local_name: str) -> None:
        self.marker = marker
        self.local_name = local_name
        super().__init__(bus, self.PATH)

    def get_properties(self) -> Dict[str, dict]:
        # Total ADV_IND budget: Flags(3) + Mfr(7) + Name(12) + 16-bit UUID(4) = 26 <= 31 bytes
        mfr_bytes = dbus.Array([dbus.Byte(b) for b in self.marker], signature="y")
        props: Dict[str, object] = {
            "Type": "peripheral",
            "ServiceUUIDs": dbus.Array([dbus.String(BLE_SERVICE_UUID)], signature="s"),
            "ManufacturerData": dbus.Dictionary({dbus.UInt16(SNAP_COMPANY_ID): mfr_bytes}, signature="qv"),
            "LocalName": dbus.String(self.local_name),
            "Discoverable": dbus.Boolean(True),
        }
        return {LE_ADV_IFACE: props}

    @dbus.service.method(DBUS_PROP_IFACE, in_signature="s", out_signature="a{sv}")
    def GetAll(self, interface: str) -> dict:
        if interface != LE_ADV_IFACE:
            raise dbus.exceptions.DBusException("org.freedesktop.DBus.Error.InvalidArgs")
        return self.get_properties()[LE_ADV_IFACE]

    @dbus.service.method(LE_ADV_IFACE, in_signature="", out_signature="")
    def Release(self) -> None:
        print("[ADV] Released by BlueZ.", flush=True)


# ---- BlueZ GATT Application / Service / Characteristics ----
class GattApplication(dbus.service.Object):
    PATH = "/com/nicohack/app"

    def __init__(self, bus: dbus.SystemBus) -> None:
        self.services: List[SpecsService] = []
        super().__init__(bus, self.PATH)

    def add_service(self, svc: "SpecsService") -> None:
        self.services.append(svc)

    @dbus.service.method(DBUS_OM_IFACE, out_signature="a{oa{sa{sv}}}")
    def GetManagedObjects(self) -> dict:
        resp: Dict[str, dict] = {}
        for svc in self.services:
            resp[svc.path] = svc.get_properties()
            for ch in svc.characteristics:
                resp[ch.path] = ch.get_properties()
        return resp


class SpecsService(dbus.service.Object):
    def __init__(self, bus: dbus.SystemBus, index: int) -> None:
        self.path = f"{GattApplication.PATH}/service{index}"
        self.characteristics: List[dbus.service.Object] = []
        super().__init__(bus, self.path)

    def add_characteristic(self, ch: dbus.service.Object) -> None:
        self.characteristics.append(ch)

    def get_properties(self) -> dict:
        return {
            GATT_SVC_IFACE: {
                "UUID": dbus.String(BLE_SERVICE_UUID),
                "Primary": dbus.Boolean(True),
                "Characteristics": dbus.Array([dbus.ObjectPath(c.path) for c in self.characteristics], signature="o"),
            }
        }

    @dbus.service.method(DBUS_PROP_IFACE, in_signature="s", out_signature="a{sv}")
    def GetAll(self, interface: str) -> dict:
        return self.get_properties()[GATT_SVC_IFACE]


class NotifyCharacteristic(dbus.service.Object):
    def __init__(self, bus: dbus.SystemBus, svc: SpecsService, index: int, on_sub_cb) -> None:
        self.path = f"{svc.path}/char{index}"
        self.svc = svc
        self.notifying = False
        self.value: List[dbus.Byte] = []
        self._on_sub_cb = on_sub_cb
        super().__init__(bus, self.path)

    def get_properties(self) -> dict:
        return {
            GATT_CHRC_IFACE: {
                "Service": dbus.ObjectPath(self.svc.path),
                "UUID": dbus.String(BLE_NOTIFY_UUID),
                "Flags": dbus.Array(["notify"], signature="s"),
            }
        }

    @dbus.service.method(DBUS_PROP_IFACE, in_signature="s", out_signature="a{sv}")
    def GetAll(self, interface: str) -> dict:
        return self.get_properties()[GATT_CHRC_IFACE]

    @dbus.service.method(GATT_CHRC_IFACE, in_signature="", out_signature="")
    def StartNotify(self) -> None:
        self.notifying = True
        print("[GATT] Client subscribed to 6e400003 (Notify ON)!", flush=True)
        self._on_sub_cb(True)

    @dbus.service.method(GATT_CHRC_IFACE, in_signature="", out_signature="")
    def StopNotify(self) -> None:
        self.notifying = False
        print("[GATT] Client unsubscribed from 6e400003 (Notify OFF).", flush=True)
        self._on_sub_cb(False)

    @dbus.service.signal(DBUS_PROP_IFACE, signature="sa{sv}as")
    def PropertiesChanged(self, interface: str, changed: dict, invalidated: list) -> None:
        pass

    def send_frame(self, frame: bytes) -> None:
        if not self.notifying:
            print("[WARN] send_frame called while notifying=False", flush=True)
        # Send in 20-byte chunks for max compatibility across Android/iOS MTUs
        chunks = [frame[i : i + 20] for i in range(0, len(frame), 20)]

        def _push(idx: int) -> bool:
            if idx >= len(chunks):
                return False
            arr = dbus.Array([dbus.Byte(b) for b in chunks[idx]], signature="y")
            self.value = arr
            self.PropertiesChanged(GATT_CHRC_IFACE, {"Value": arr}, [])
            if idx + 1 < len(chunks):
                GLib.timeout_add(15, _push, idx + 1)
            return False

        GLib.idle_add(_push, 0)


class WriteCharacteristic(dbus.service.Object):
    def __init__(self, bus: dbus.SystemBus, svc: SpecsService, index: int, on_write_cb) -> None:
        self.path = f"{svc.path}/char{index}"
        self.svc = svc
        self._on_write_cb = on_write_cb
        super().__init__(bus, self.path)

    def get_properties(self) -> dict:
        return {
            GATT_CHRC_IFACE: {
                "Service": dbus.ObjectPath(self.svc.path),
                "UUID": dbus.String(BLE_WRITE_UUID),
                "Flags": dbus.Array(["write", "write-without-response"], signature="s"),
            }
        }

    @dbus.service.method(DBUS_PROP_IFACE, in_signature="s", out_signature="a{sv}")
    def GetAll(self, interface: str) -> dict:
        return self.get_properties()[GATT_CHRC_IFACE]

    @dbus.service.method(GATT_CHRC_IFACE, in_signature="aya{sv}", out_signature="")
    def WriteValue(self, value: list, options: dict) -> None:
        raw = bytes(int(b) for b in value)
        self._on_write_cb(raw)


# ---- Protocol Oracle State Machine ----
class OracleHandler:
    def __init__(self, marker: bytes) -> None:
        self.marker = marker
        self.notify_char: Optional[NotifyCharacteristic] = None
        self.rx_buf = bytearray()
        self.nc: Optional[bytes] = None
        self.pc: Optional[bytes] = None
        self.ns: Optional[bytes] = None
        self.ps: Optional[bytes] = None
        self.shared_secret: Optional[bytes] = None
        self.samples: List[dict] = []

    def on_sub(self, active: bool) -> None:
        self.rx_buf.clear()

    def on_write(self, chunk: bytes) -> None:
        print(f"  [GATT RX chunk] len={len(chunk):2d} hex={chunk.hex()}", flush=True)
        self.rx_buf.extend(chunk)
        while len(self.rx_buf) >= 4:
            kind = self.rx_buf[0]
            size = self.rx_buf[1] | (self.rx_buf[2] << 8) | (self.rx_buf[3] << 16)
            if size > 65536:
                print(f"  [WARN] implausible frame size {size}, clearing rx_buf", flush=True)
                self.rx_buf.clear()
                return
            if len(self.rx_buf) < 4 + size:
                return
            body = bytes(self.rx_buf[4 : 4 + size])
            del self.rx_buf[: 4 + size]
            self._handle_frame(kind, body)

    def _handle_frame(self, kind: int, body: bytes) -> None:
        print(f"[RX FRAME] kind=0x{kind:02x} len={len(body)} hex={body.hex()}", flush=True)
        if kind != 1 or len(body) < 3:
            return
        cmd = body[0] | (body[1] << 8)
        seq = body[2]
        payload = body[3:]

        if cmd == 80:  # KeyExchange
            nc = pb_first_bytes(payload, 1)
            pc = pb_first_bytes(payload, 2)
            if not nc or not pc or len(pc) != 32:
                print(f"[WARN] unexpected cmd 80 payload: {payload.hex()}", flush=True)
                return
            priv = x25519.X25519PrivateKey.generate()
            ps = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            ns = secrets.token_bytes(16)
            s = priv.exchange(x25519.X25519PublicKey.from_public_bytes(pc))

            self.nc, self.pc, self.ns, self.ps, self.shared_secret = nc, pc, ns, ps, s
            print(f"\n[ORACLE] Caught cmd 80 (KeyExchange, seq=0x{seq:02x})!", flush=True)
            print(f"         Nc = {nc.hex()}", flush=True)
            print(f"         Pc = {pc.hex()}", flush=True)
            print(f"         Ns = {ns.hex()}", flush=True)
            print(f"         Ps = {ps.hex()}", flush=True)
            print(f"         S  = {s.hex()}", flush=True)

            # Reply matches golden capture CONN3 RX[0] byte-for-byte:
            # 01 38 00 00  00 50 00 <seq>  0a 10 <Ns> 12 20 <Ps>
            resp_body = bytes([0x00, 0x50, 0x00, seq]) + pb_bytes(1, ns) + pb_bytes(2, ps)
            ln = len(resp_body)
            frame = bytes([1, ln & 0xFF, (ln >> 8) & 0xFF, (ln >> 16) & 0xFF]) + resp_body
            assert self.notify_char is not None
            self.notify_char.send_frame(frame)
            print("[ORACLE] Sent cmd 80 reply -> waiting for Snapchat's cmd 116 PeerVerif...", flush=True)

        elif cmd == 116:  # PeerVerif
            f1 = pb_first_bytes(payload, 1) or b""
            f2 = pb_first_bytes(payload, 2) or b""
            print(f"\n[ORACLE] *** CAUGHT GENUINE cmd 116 (PeerVerif, seq=0x{seq:02x})! ***", flush=True)
            if self.shared_secret is None or self.nc is None or self.pc is None or self.ns is None or self.ps is None:
                print("[WARN] received cmd 116 before cmd 80!", flush=True)
                return
            sample = {
                "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
                "marker": self.marker.decode("ascii", errors="replace"),
                "nc": self.nc.hex(),
                "pc": self.pc.hex(),
                "ns": self.ns.hex(),
                "ps": self.ps.hex(),
                "S": self.shared_secret.hex(),
                "pv_seq": seq,
                "pv_f1": f1.hex(),
                "pv_f2": f2.hex(),
                "pv_raw": body.hex(),
            }
            self.samples.append(sample)
            OUT_FILE.write_text(json.dumps(self.samples, indent=2) + "\n", encoding="utf-8")
            print("\n========== COPY/PASTE THIS GROUND-TRUTH JSON ==========", flush=True)
            print(json.dumps(sample, indent=2), flush=True)
            print("=======================================================\n", flush=True)
            print(f"[ORACLE] Saved to {OUT_FILE}", flush=True)


def main() -> int:
    ap = argparse.ArgumentParser(description="Linux BlueZ Fake-Glasses BLE Oracle for Spectacles 2 (Nico)")
    ap.add_argument("--adapter", default="hci0", help="BlueZ adapter name (default: hci0)")
    ap.add_argument("--marker", default="070", help="Snap manufacturer pairing marker (default: 070)")
    ap.add_argument("--name", default="\U0001f60e Specs", help="BLE LocalName (default: '😎 Specs')")
    args = ap.parse_args()

    marker = args.marker.encode("ascii")
    dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
    bus = dbus.SystemBus()

    adapter_path = f"/org/bluez/{args.adapter}"
    adapter_obj = bus.get_object(BLUEZ_SERVICE, adapter_path)
    adapter_props = dbus.Interface(adapter_obj, DBUS_PROP_IFACE)
    adapter_props.Set(ADAPTER_IFACE, "Powered", dbus.Boolean(True))
    adapter_props.Set(ADAPTER_IFACE, "Alias", dbus.String(args.name))

    adv_mgr = dbus.Interface(adapter_obj, LE_ADV_MGR_IFACE)
    gatt_mgr = dbus.Interface(adapter_obj, GATT_MGR_IFACE)

    handler = OracleHandler(marker)
    app = GattApplication(bus)
    svc = SpecsService(bus, 0)
    w_char = WriteCharacteristic(bus, svc, 0, handler.on_write)
    n_char = NotifyCharacteristic(bus, svc, 1, handler.on_sub)
    handler.notify_char = n_char
    svc.add_characteristic(w_char)
    svc.add_characteristic(n_char)
    app.add_service(svc)

    adv = SpecsAdvertisement(bus, marker, args.name)

    mainloop = GLib.MainLoop()

    def on_gatt_ok() -> None:
        print("[ORACLE] GATT service 0xFE45 (6e400002 / 6e400003) registered!", flush=True)

    def on_gatt_err(err) -> None:
        print(f"[ERROR] RegisterApplication failed: {err}", flush=True)
        mainloop.quit()

    def on_adv_ok() -> None:
        print(
            f"[ORACLE] Advertising connectable ADV_IND on {args.adapter}: "
            f"Name={args.name!r}, Mfr=0x03C2 {marker!r}, UUID=0xFE45!\n"
            f"         1. Keep the REAL glasses out of pairing mode.\n"
            f"         2. On your UNROOTED iPhone or Android phone, open Snapchat -> Spectacles -> Pair New Spectacles.\n"
            f"         3. Watch below — paste the GROUND-TRUTH JSON once cmd 116 arrives.\n"
            f"         Press Ctrl+C to stop.\n",
            flush=True,
        )

    def on_adv_err(err) -> None:
        print(f"[ERROR] RegisterAdvertisement failed: {err}", flush=True)
        mainloop.quit()

    gatt_mgr.RegisterApplication(
        app.PATH,
        {},
        reply_handler=on_gatt_ok,
        error_handler=on_gatt_err,
    )
    adv_mgr.RegisterAdvertisement(
        adv.PATH,
        {},
        reply_handler=on_adv_ok,
        error_handler=on_adv_err,
    )

    try:
        mainloop.run()
    except KeyboardInterrupt:
        print("\n[ORACLE] Stopping...", flush=True)
    finally:
        try:
            adv_mgr.UnregisterAdvertisement(adv.PATH)
        except Exception:
            pass
        try:
            gatt_mgr.UnregisterApplication(app.PATH)
        except Exception:
            pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
