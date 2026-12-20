# Changes and Attribution (CPAL-1.0 Section 3.3)

This project is derived in part from **Malibu** (<https://github.com/Cynostial/malibu>),
an open-source iOS client for Snap Spectacles 2.

- **Original Code:** Malibu iOS application source code (excluding third-party material identified in Malibu's `LEGAL` notice)
- **Original and Initial Developer:** Leon M'laiel (Cynostial) — <https://github.com/Cynostial>
- **Copyright:** Copyright (c) 2026 Leon M'laiel. All Rights Reserved.
- **License:** Common Public Attribution License Version 1.0 (`CPAL-1.0`, see `LICENSE`)

## Modification History

### 2026-11-29
- Ported the Spectacles 2 BLE pairing flow, AES-128-GCM packet encryption, Wi-Fi TCP media downloader, and SPVM proof engine from Malibu's Swift/C implementation to standalone Python for Windows (`nico_pull.py`).
- Added incrementing per-connection BLE sequence numbers (`use_seq=True`), required by Spectacles 2 "Nico" (`v2.15.2`).
- Added `winrt={"use_cached_services": False}` to `BleakClient` to avoid Windows GATT cache poisoning after abrupt BLE disconnects.
- Added automated Windows Wi-Fi AP join/cleanup via `netsh` (keeping wired Ethernet untouched) and clean circular-crop ffmpeg presets (`16:9`, `4:3`, `1:1`, `9:16`).
- Added `nico_studio.py` and `Start Nico Studio.bat`: a localhost-only (`127.0.0.1:8765`) Python web gallery, charging-gated auto-sync loop, and background ffmpeg exporter with optional 1080p Lanczos upscale and fisheye lens correction.
- Added `tools/linux_bluez_oracle.py`: a standalone Linux BlueZ fake-glasses BLE peripheral used during research to verify the Nico pairing handshake against the stock app without rooting a phone.

### 2026-12-20
- Prepared standalone public release: removed `ProofVM.bin` from distribution (users fetch `Malibu/ProofVM.bin` directly from Malibu), removed any local device address hint, and added explicit CPAL-1.0 Exhibit A/B notices.
