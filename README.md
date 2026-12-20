# Nico Studio — Snapchat-Free Windows Client for Snap Spectacles 2 ("Nico")

Pair, sync, preview, and export **1080p de-fisheyed video** from 2018 Snap Spectacles 2 ("Nico") directly on **Windows** — completely without Snapchat.

> **Attribution (CPAL-1.0):** The Spectacles 2 protocol and ProofVM engine used here are derived from **Malibu** (<https://github.com/Cynostial/malibu>), **Created by Leon M'laiel (Cynostial)** — Copyright (c) 2026 Leon M'laiel. See [`LICENSE`](LICENSE) and [`CHANGES.md`](CHANGES.md).

---

## What's Inside

- **`nico_pull.py`** — Standalone Windows/Python CLI tool: pairs over BLE (X25519 + ProofVM + AES-128-GCM), reads battery/charging/storage/firmware, spins up the glasses' local 2.4 GHz Wi-Fi AP, pulls raw 1280×1280 @ 60fps MP4s over TCP, and shuts the AP back down.
- **`nico_studio.py` + `Start Nico Studio.bat`** — Localhost-only (`http://127.0.0.1:8765`) web gallery and auto-sync app built on Python's standard library:
  - Live glasses status bar (battery, charging, free storage, firmware)
  - Charging-gated **Auto-sync** (pulls once per charge session so it won't drain aging batteries overnight)
  - Inline playback + one-click export to **16:9 / 4:3 / 1:1 / 9:16** with optional **1080p** upscale and **De-fisheye** lens correction
  - Raw masters are kept untouched in `nico_downloads/` (never re-downloaded or deleted)
- **`tools/linux_bluez_oracle.py`** — Standalone Linux BlueZ "fake glasses" BLE peripheral used to verify the Nico pairing handshake against the stock, unrooted Snapchat app.

---

## Key Technical Discoveries

If you're working with Spectacles 2 ("Nico", firmware `v2.15.2`) on Windows, four gotchas mattered most:

1. **Windows requires Bluetooth Classic pairing first.**
   The glasses silently drop BLE `cmd 116` (PeerVerif) at +20 seconds until the PC has bonded over **Bluetooth Classic** first. Pair the glasses once in **Windows Settings → Bluetooth & devices → Add device** (they will connect and drop — that's normal), then run `python nico_pull.py pair`. PeerVerif succeeds on the first try (~1.6 s).
2. **Per-connection BLE sequence numbers.**
   Nico requires the incrementing per-connection sequence byte (`74 00 01`) on PeerVerif rather than `seq=0`.
3. **Windows WinRT GATT cache poisoning.**
   After an abrupt BLE disconnect, Windows can cache an empty GATT table for the glasses, causing subsequent connects to fail immediately until `BleakClient` is initialized with `winrt={"use_cached_services": False}`.
4. **Aged 2018 batteries brown out under Ambarella load.**
   Both recording and Wi-Fi transfer spin up the Ambarella SoC. On worn-out 2018 cells, voltage sag triggers `AmbaWatchdog` and powers off the SoC before recording or transfer starts. **Workaround:** keep the glasses plugged into USB power (PC or a small pocket USB power bank via the magnetic cable). They record reliably and report `charging=true`, allowing Nico Studio to auto-sync wirelessly.

---

## Requirements

- **Windows 10 / 11** with Bluetooth and Wi-Fi (wired Ethernet stays online during transfer)
- **Python 3.10+**
- **`Malibu/ProofVM.bin`** fetched directly from <https://github.com/Cynostial/malibu>

> **Why isn't `ProofVM.bin` included here?**
> Per Malibu's `LEGAL` notice, `ProofVM.bin` is a separate compatibility asset derived from a legacy third-party component and is outside the CPAL-1.0 grant. This repository does not redistribute it — download `Malibu/ProofVM.bin` directly from [Cynostial/malibu](https://github.com/Cynostial/malibu) and drop it next to `nico_pull.py`.

---

## Quick Start (Windows)

### 1. Install dependencies

```powershell
python -m pip install -r requirements.txt
```

### 2. Place `ProofVM.bin`

Download `Malibu/ProofVM.bin` from <https://github.com/Cynostial/malibu> and save it in this folder as `ProofVM.bin`.

Verify everything works before touching the glasses:

```powershell
python nico_pull.py selftest
```

You should see: `[SELF-TEST] PASS (AES-128-GCM + Protobuf + ProofVM verified ...)`.

### 3. Pair your glasses (one-time)

1. Turn **off** Bluetooth on any phone previously paired with the glasses.
2. Put Nico in pairing mode: hold the button for **~7 seconds** until the LED flashes white/yellow, then release.
   *(Tip: holding 20 s does a soft restart; holding 20 s, releasing, and pressing once more factory-resets.)*
3. **First, bond over Bluetooth Classic in Windows:** open **Settings → Bluetooth & devices → Add device → Bluetooth** and select the Spectacles. It will pair and disconnect — that's expected.
4. Now run BLE pairing (re-arm the glasses if the pairing LED stopped flashing):

```powershell
python nico_pull.py pair
```

This creates a local `nico_pairing.json` file (ignored by git — keep it private; it holds your glasses' session key).

### 4. Launch Nico Studio

Double-click **`Start Nico Studio.bat`** (or run `python nico_studio.py --open-browser`).

- Opens `http://127.0.0.1:8765` in your browser.
- Snap the magnetic charging cable onto the glasses and click **Sync Now** (or leave **Auto-sync** on).
- Export any clip to `16:9`, `4:3`, `1:1`, or `9:16` with optional **1080p** and **De-fisheye**.

### CLI Usage (Optional)

```powershell
python nico_pull.py info
python nico_pull.py pull
python nico_pull.py pull --manual-wifi
python nico_pull.py crop nico_downloads/<clip_id>.mp4 --crop 16:9
```

---

## Privacy & Safety Notes

- **Localhost only:** Nico Studio binds strictly to `127.0.0.1` with CSRF origin checks and strict filename validation.
- **No cloud, no Snapchat:** Everything runs locally between your PC and the glasses.
- **Keep `nico_pairing.json` private:** It stores the persistent AES-128-GCM key for your paired unit and is listed in `.gitignore`.
- **Non-destructive:** Only documented read/info/pull commands are used. Clips are never deleted from the glasses.

---

## License & Credits

- Licensed under the **Common Public Attribution License Version 1.0 (`CPAL-1.0`)** — see [`LICENSE`](LICENSE).
- Protocol & ProofVM: **Created by Leon M'laiel (Cynostial)** (<https://github.com/Cynostial>) — Copyright (c) 2026 Leon M'laiel.
- This project is an independent interoperability tool and is not affiliated with or endorsed by Snap Inc.
