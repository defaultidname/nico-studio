#!/usr/bin/env python3
"""
Nico Studio - local web gallery + auto-sync for Snap Spectacles 2 ("Nico").

Wraps the CLI tool nico_pull.py with:
  * A localhost-only web UI (http://127.0.0.1:8765) to preview clips, see glasses
    status, pull on demand, and export crops (16:9 / 4:3 / 1:1 / 9:16) with optional
    1080p upscale and fisheye de-warp.
  * A background auto-sync loop: when the glasses are seen AND report charging=true,
    it pulls any new raw 1280x1280 masters into nico_downloads/ (never deleting,
    never re-downloading).

Pure Python standard library (http.server + threading). No extra installs.

The contents of this file are subject to the Common Public Attribution License
Version 1.0 (the "License"); you may not use this file except in compliance with
the License. You may obtain a copy of the License at
https://opensource.org/license/CPAL-1.0. Software distributed under the License is
distributed on an "AS IS" basis, WITHOUT WARRANTY OF ANY KIND, either express or
implied. See LICENSE for the specific language governing rights and limitations
under the License.

The Original Code is the Malibu iOS application source code
(https://github.com/Cynostial/malibu), except third-party material identified
in Malibu's LEGAL notice.
The Original Developer and Initial Developer is Leon M'laiel (Cynostial).
All portions of the Original Code written by Leon M'laiel (Cynostial) are
Copyright (c) 2026 Leon M'laiel. All Rights Reserved.
"""
from __future__ import annotations

import argparse
import asyncio
import html
import json
import os
import re
import socket
import subprocess
import threading
import time
import webbrowser
from collections import deque
from pathlib import Path
from typing import Dict, List, Optional

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import nico_pull

# ---------------------------------------------------------------------------
# Config / paths (reuse nico_pull's defaults so pairing + downloads line up)
# ---------------------------------------------------------------------------
APP_DIR = Path(nico_pull.__file__).resolve().parent
OUT_DIR = Path(nico_pull.DEFAULT_OUT_DIR)
EXPORTS_DIR = OUT_DIR / "exports"
STATE_FILE = Path(nico_pull.DEFAULT_STATE_FILE)
PROOF_BIN = Path(nico_pull.DEFAULT_PROOF_BIN)
BLE_ADDRESS_HINT = ""  # populated automatically from nico_pairing.json after pairing

HOST = "127.0.0.1"
DEFAULT_PORT = 8765
ALLOWED_ORIGINS: set = set()  # filled in main(): the localhost origins allowed to POST (CSRF guard)

# 1080p upscale targets per aspect (lanczos), matching the zero-white crop presets.
UPSCALE_TARGETS: Dict[str, tuple] = {
    "16:9": (1920, 1080),
    "9:16": (1080, 1920),
    "4:3": (1440, 1080),
    "1:1": (1080, 1080),
}

# Strict filename validation (prevents path traversal). Raw clip ids are hex;
# export names add _<ratio>[_1080p][_dewarp]. Both are covered by [A-Za-z0-9_-]+.
CLIP_RE = re.compile(r"^[A-Za-z0-9_-]+\.mp4$")
THUMB_RE = re.compile(r"^[A-Za-z0-9_-]+\.jpg$")
CLIP_ID_RE = re.compile(r"^[A-Za-z0-9]+$")  # raw master id (no underscore)

# Auto-sync pacing
AUTOSYNC_POLL_SECONDS = 50.0      # how often the loop wakes to do a quick scan
AUTOSYNC_COOLDOWN_SECONDS = 180.0  # min seconds between BLE connects (don't drain)

# ---------------------------------------------------------------------------
# Shared state (guarded by _state_lock). No secrets ever stored/exposed here.
# ---------------------------------------------------------------------------
_state_lock = threading.Lock()
_ble_lock = threading.Lock()  # ONLY one BLE operation at a time (manual + auto never collide)

STATUS: Dict[str, object] = {
    "battery_pct": None,
    "charging": None,
    "storage_free_pct": None,
    "firmware": None,
    "frame": None,
    "updated": None,
}
LOG: "deque[str]" = deque(maxlen=250)
SYNC = {"running": False, "last_pull_time": 0.0, "last_connect_time": 0.0, "last_result": None,
        "pulled_this_charge": False, "last_pull_storage": None}
AUTOSYNC = {"enabled": True}
JOBS: Dict[str, Dict[str, object]] = {}
_job_counter = [0]

EXTRA_EXPORT_DIR: Optional[Path] = None  # optional --export-dir mirror

_VM = None
_duration_cache: Dict[tuple, Optional[float]] = {}
_scan_misses = [0]  # consecutive auto-sync scan misses; 2 in a row = Nico really left (clear latch)


def log(msg: str) -> None:
    line = f"{time.strftime('%H:%M:%S')}  {msg}"
    with _state_lock:
        LOG.append(line)
    print("[studio]", msg, flush=True)


def get_vm():
    global _VM
    if _VM is None:
        _VM = nico_pull.ProofVM(PROOF_BIN)
    return _VM


# ---------------------------------------------------------------------------
# Status helpers
# ---------------------------------------------------------------------------
def _update_status(info: Dict[str, object]) -> None:
    with _state_lock:
        for k in ("battery_pct", "charging", "storage_free_pct", "firmware", "frame"):
            if k in info:
                STATUS[k] = info[k]
        STATUS["updated"] = time.strftime("%Y-%m-%d %H:%M:%S")


def _public_status() -> Dict[str, object]:
    with _state_lock:
        s = {k: STATUS[k] for k in STATUS}
        s["autosync"] = AUTOSYNC["enabled"]
        s["syncing"] = SYNC["running"]
        last_pull = SYNC["last_pull_time"]
    s["last_pull"] = (
        time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(last_pull)) if last_pull else None
    )
    s["paired"] = STATE_FILE.exists()
    return s


# ---------------------------------------------------------------------------
# Clip listing
# ---------------------------------------------------------------------------
def _probe_duration(mp4: Path) -> Optional[float]:
    try:
        key = (str(mp4), mp4.stat().st_mtime_ns)
    except OSError:
        return None
    if key in _duration_cache:
        return _duration_cache[key]
    dur: Optional[float] = None
    try:
        ff = nico_pull.find_ffmpeg()
        res = subprocess.run([ff, "-i", str(mp4)], capture_output=True, text=True)
        m = re.search(r"Duration:\s*(\d+):(\d+):(\d+(?:\.\d+)?)", res.stderr)
        if m:
            dur = int(m.group(1)) * 3600 + int(m.group(2)) * 60 + float(m.group(3))
    except Exception:
        dur = None
    _duration_cache[key] = dur
    return dur


def list_clips_data() -> List[Dict[str, object]]:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    items: List[Dict[str, object]] = []
    for mp4 in OUT_DIR.glob("*.mp4"):
        stem = mp4.stem
        if "_" in stem:  # skip legacy crop outputs (<id>_16x9.mp4); exports live in exports/
            continue
        if not CLIP_RE.match(mp4.name):
            continue
        try:
            st = mp4.stat()
        except OSError:
            continue
        dur = _probe_duration(mp4)
        exports = []
        if EXPORTS_DIR.exists():
            exports = sorted(p.name for p in EXPORTS_DIR.glob(f"{stem}_*.mp4"))
        items.append({
            "id": stem,
            "size": st.st_size,
            "size_mb": round(st.st_size / (1024 * 1024), 1),
            "mtime": st.st_mtime,
            "date": time.strftime("%Y-%m-%d %H:%M", time.localtime(st.st_mtime)),
            "duration": round(dur, 1) if dur else None,
            "thumb": (OUT_DIR / f"{stem}.jpg").exists(),
            "exports": exports,
        })
    items.sort(key=lambda x: x["mtime"], reverse=True)
    return items


# ---------------------------------------------------------------------------
# Export (ffmpeg) - reuses nico_pull.CROP_PRESETS + find_ffmpeg
# ---------------------------------------------------------------------------
def _export_name(cid: str, ratio: str, upscale: bool, dewarp: bool) -> str:
    name = f"{cid}_{ratio.replace(':', 'x')}"
    if upscale:
        name += "_1080p"
    if dewarp:
        name += "_dewarp"
    return name + ".mp4"


def _build_export_cmd(src: Path, dst: Path, ratio: str, upscale: bool, dewarp: bool) -> List[str]:
    ff = nico_pull.find_ffmpeg()
    w, h = nico_pull.CROP_PRESETS[ratio]
    tw, th = UPSCALE_TARGETS[ratio] if upscale else (w, h)
    filters: List[str] = []
    if dewarp:
        # Mild fisheye straighten BEFORE crop. Verified (synthetic mask-only frame +
        # per-pixel radius test) that the circular white mask region (r > 610) never
        # enters any preset crop corner, with OR without de-warp, so the crop stays at
        # the exact verified preset size - no tightening, no footage discarded.
        filters.append("lenscorrection=k1=-0.18:k2=0.02")
    filters.append(f"crop={w}:{h}:(iw-{w})/2:(ih-{h})/2")
    if upscale:
        filters.append(f"scale={tw}:{th}:flags=lanczos")
    vf = ",".join(filters)
    return [
        ff, "-y", "-v", "error", "-i", str(src),
        "-vf", vf,
        "-c:v", "libx264", "-crf", "17", "-preset", "medium",
        "-pix_fmt", "yuv420p",
        "-c:a", "copy",
        "-movflags", "+faststart",
        str(dst),
    ]


def run_export_job(job_id: str, cid: str, ratio: str, upscale: bool, dewarp: bool) -> None:
    src = OUT_DIR / f"{cid}.mp4"
    try:
        if not src.exists():
            raise FileNotFoundError(f"Master not found: {src.name}")
        EXPORTS_DIR.mkdir(parents=True, exist_ok=True)
        out_name = _export_name(cid, ratio, upscale, dewarp)
        dst = EXPORTS_DIR / out_name
        cmd = _build_export_cmd(src, dst, ratio, upscale, dewarp)
        log(f"Export start: {out_name}")
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError((res.stderr or "ffmpeg failed").strip()[:400])
        # optional mirror to a cloud/export dir
        if EXTRA_EXPORT_DIR is not None:
            try:
                EXTRA_EXPORT_DIR.mkdir(parents=True, exist_ok=True)
                import shutil
                shutil.copy2(dst, EXTRA_EXPORT_DIR / out_name)
            except Exception as e:
                log(f"Export mirror failed: {e}")
        with _state_lock:
            JOBS[job_id].update(status="done", output=out_name)
        log(f"Export done: {out_name}")
    except Exception as e:
        with _state_lock:
            JOBS[job_id].update(status="error", error=str(e))
        log(f"Export failed: {e}")


# ---------------------------------------------------------------------------
# BLE sync (runs nico_pull's reconnect + do_pull inside its own asyncio loop)
# ---------------------------------------------------------------------------
async def _sync_coro(manual: bool, scan_timeout: float) -> Dict[str, object]:
    state = nico_pull.PairingState.load(STATE_FILE)
    if state is None:
        return {"ok": False, "error": "Not paired yet. Run: python nico_pull.py pair"}
    ble = nico_pull.SpectaclesBLE(get_vm())
    ble.verbose_ble = False  # keep the studio console quiet
    result: Dict[str, object] = {"ok": False}
    try:
        # Stamp the connect attempt BEFORE connecting so a failed/absent connect still
        # honours the auto-sync cooldown (otherwise a failing connect retries every poll).
        with _state_lock:
            SYNC["last_connect_time"] = time.time()
        await ble.scan_and_connect(for_pairing=False, known_address=state.ble_address, timeout=scan_timeout)
        await ble.enable_security(state.key)
        info = await ble.read_device_info()
        _update_status(info)
        charging = info.get("charging") is True
        storage = info.get("storage_free_pct")
        pulled = None
        if not charging:
            # Unplugged: never start Wi-Fi, and clear the per-charge latch so the next
            # time Nico is put on the charger a fresh pull runs.
            with _state_lock:
                SYNC["pulled_this_charge"] = False
            log("Status read OK, but charging=false - not starting Wi-Fi (plug in to pull).")
        else:
            if manual:
                do_pull_now = True  # Sync Now always pulls when charging
            else:
                with _state_lock:
                    already = SYNC["pulled_this_charge"]
                    last_storage = SYNC["last_pull_storage"]
                # Auto: pull once per charge session, or again only if storage changed
                # (a new clip was recorded). Prevents ~160 Wi-Fi boots overnight.
                do_pull_now = (not already) or (storage is not None and storage != last_storage)
            if do_pull_now:
                log(f"charging=true (battery {info.get('battery_pct')}%) - pulling new clips...")
                pulled = await nico_pull.do_pull(
                    ble, state, OUT_DIR, manual_wifi=False, device_info=info, interactive=False
                )
                with _state_lock:
                    SYNC["last_pull_time"] = time.time()
                    SYNC["pulled_this_charge"] = True
                    SYNC["last_pull_storage"] = storage
                n = len(pulled.get("new", [])) if isinstance(pulled, dict) else 0
                sk = pulled.get("skipped", 0) if isinstance(pulled, dict) else 0
                log(f"Imported {n} new clip(s), {sk} already present.")
            else:
                log("Already synced this charge session (no storage change) - skipping Wi-Fi pull.")
        result = {"ok": True, "charging": charging, "pulled": pulled, "status": _public_status()}
    except Exception as e:
        log(f"Sync error: {e}")
        result = {"ok": False, "error": str(e)}
    finally:
        try:
            await ble.disconnect()
        except Exception:
            pass
    return result


def run_sync(manual: bool) -> Dict[str, object]:
    """Blocking; guarded by _ble_lock so manual + auto never collide."""
    if not _ble_lock.acquire(blocking=False):
        log("Sync requested but one is already running - ignored.")
        return {"ok": False, "error": "A sync is already in progress."}
    try:
        with _state_lock:
            SYNC["running"] = True
        scan_timeout = 25.0 if manual else 8.0
        try:
            res = asyncio.run(_sync_coro(manual, scan_timeout))
        except Exception as e:
            res = {"ok": False, "error": str(e)}
            log(f"Sync crashed: {e}")
        with _state_lock:
            SYNC["last_result"] = res
        return res
    finally:
        with _state_lock:
            SYNC["running"] = False
        _ble_lock.release()


def start_sync_thread(manual: bool) -> None:
    threading.Thread(target=run_sync, args=(manual,), daemon=True).start()


async def _quick_scan(address: str, timeout: float) -> bool:
    try:
        from bleak import BleakScanner
    except Exception:
        return False
    try:
        devices = await BleakScanner.discover(timeout=timeout)
    except Exception:
        return False
    addr = (address or "").lower()
    for d in devices:
        if (getattr(d, "address", "") or "").lower() == addr:
            return True
    return False


def autosync_loop() -> None:
    log(f"Auto-sync loop armed (poll {int(AUTOSYNC_POLL_SECONDS)}s, cooldown {int(AUTOSYNC_COOLDOWN_SECONDS)}s).")
    while True:
        time.sleep(AUTOSYNC_POLL_SECONDS)
        try:
            if not AUTOSYNC["enabled"]:
                continue
            with _state_lock:
                running = SYNC["running"]
                last_connect = SYNC["last_connect_time"]
            if running:
                continue
            if time.time() - last_connect < AUTOSYNC_COOLDOWN_SECONDS:
                continue
            state = nico_pull.PairingState.load(STATE_FILE)
            if state is None:
                continue
            target_addr = state.ble_address or BLE_ADDRESS_HINT
            if not target_addr:
                continue
            # Cheap host-side scan first; only connect (which drains Nico) if it's actually present.
            try:
                seen = asyncio.run(_quick_scan(target_addr, 4.0))
            except Exception:
                seen = False
            if not seen:
                # Require 2 consecutive misses before deciding Nico really left (BLE scans are
                # flaky); then clear the latch so re-docking after wearing pulls fresh clips.
                _scan_misses[0] += 1
                if _scan_misses[0] >= 2:
                    with _state_lock:
                        SYNC["pulled_this_charge"] = False
                continue
            _scan_misses[0] = 0
            log("Auto-sync: glasses detected - connecting to check status...")
            run_sync(manual=False)
        except Exception as e:
            log(f"Auto-sync loop error: {e}")


# ---------------------------------------------------------------------------
# Web UI (single self-contained page)
# ---------------------------------------------------------------------------
PAGE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Nico Studio</title>
<style>
  :root{
    --bg:#0e1116; --panel:#171c25; --panel2:#1f2733; --line:#2a3340;
    --text:#e8edf4; --dim:#9aa7b8; --accent:#5aa0ff; --good:#48d18a; --warn:#ffb454; --bad:#ff6b6b;
    --radius:14px;
  }
  *{box-sizing:border-box}
  body{margin:0;background:var(--bg);color:var(--text);
       font:15px/1.5 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif}
  a{color:var(--accent)}
  header{position:sticky;top:0;z-index:5;background:rgba(14,17,22,.92);
         backdrop-filter:blur(6px);border-bottom:1px solid var(--line);padding:14px 20px}
  .wrap{max-width:1180px;margin:0 auto;padding:0 20px}
  h1{font-size:19px;margin:0;display:flex;align-items:center;gap:10px}
  .dot{width:9px;height:9px;border-radius:50%;background:var(--dim);display:inline-block}
  .dot.on{background:var(--good);box-shadow:0 0 8px var(--good)}
  .status{display:flex;flex-wrap:wrap;gap:10px 18px;align-items:center;margin-top:10px}
  .chip{background:var(--panel);border:1px solid var(--line);border-radius:10px;
        padding:6px 12px;font-size:13px;display:flex;gap:7px;align-items:center}
  .chip b{color:var(--text);font-weight:600}
  .chip .k{color:var(--dim)}
  .spacer{flex:1}
  button{font:inherit;cursor:pointer;border-radius:10px;border:1px solid var(--line);
         background:var(--panel2);color:var(--text);padding:7px 13px}
  button:hover{border-color:var(--accent)}
  button.primary{background:var(--accent);border-color:var(--accent);color:#06101f;font-weight:600}
  button:disabled{opacity:.5;cursor:default}
  .toggle{display:flex;align-items:center;gap:8px;font-size:13px;color:var(--dim)}
  .switch{width:38px;height:22px;border-radius:12px;background:var(--line);position:relative;transition:.15s}
  .switch.on{background:var(--good)}
  .switch i{position:absolute;top:2px;left:2px;width:18px;height:18px;border-radius:50%;
            background:#fff;transition:.15s}
  .switch.on i{left:18px}
  main{max-width:1180px;margin:18px auto;padding:0 20px}
  #log{background:#0a0d12;border:1px solid var(--line);border-radius:10px;padding:8px 12px;
       font:12px/1.5 ui-monospace,Consolas,monospace;color:var(--dim);height:70px;overflow:auto;margin-top:10px}
  .grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(330px,1fr));gap:16px;margin-top:8px}
  .card{background:var(--panel);border:1px solid var(--line);border-radius:var(--radius);overflow:hidden}
  .card video{width:100%;display:block;background:#000;aspect-ratio:1/1;object-fit:contain}
  .card .meta{padding:10px 13px}
  .card .cid{font:12px ui-monospace,Consolas,monospace;color:var(--dim);word-break:break-all}
  .card .sub{color:var(--dim);font-size:12px;margin-top:3px}
  .exp{padding:0 13px 13px}
  .row{display:flex;flex-wrap:wrap;gap:6px;align-items:center;margin-top:8px}
  select{font:inherit;background:var(--panel2);color:var(--text);border:1px solid var(--line);
         border-radius:8px;padding:6px 8px}
  label.cb{display:flex;align-items:center;gap:5px;font-size:12px;color:var(--dim)}
  .exlist{margin-top:8px;font-size:12px}
  .exlist a{display:inline-block;margin:2px 8px 2px 0}
  .empty{color:var(--dim);text-align:center;padding:60px 20px}
  footer{max-width:1180px;margin:30px auto 50px;padding:0 20px;color:var(--dim);font-size:12px;
         border-top:1px solid var(--line);padding-top:14px}
  .jobmsg{font-size:12px;margin-top:6px;min-height:16px}
  .jobmsg.err{color:var(--bad)} .jobmsg.ok{color:var(--good)} .jobmsg.run{color:var(--warn)}
</style>
</head>
<body>
<header>
 <div class="wrap">
  <h1><span id="live" class="dot"></span> Nico Studio
      <span style="font-size:12px;color:var(--dim);font-weight:400">Snapchat-free clip gallery</span></h1>
  <div class="status">
    <div class="chip"><span class="k">Battery</span><b id="s-batt">-</b></div>
    <div class="chip"><span class="k">Charging</span><b id="s-chg">-</b></div>
    <div class="chip"><span class="k">Free</span><b id="s-stor">-</b></div>
    <div class="chip"><span class="k">Firmware</span><b id="s-fw">-</b></div>
    <div class="spacer"></div>
    <div class="toggle" id="autowrap" title="Auto-pull new clips whenever Nico is on the charger">
      <span>Auto-sync</span><div class="switch" id="autosw"><i></i></div>
    </div>
    <button class="primary" id="syncbtn">Sync Now</button>
  </div>
  <div id="log"></div>
 </div>
</header>
<main>
  <div id="grid" class="grid"></div>
  <div id="empty" class="empty" style="display:none">
    No clips yet. Put Nico on the charger and press <b>Sync Now</b> (or record a clip first).
  </div>
</main>
<footer>
  Raw masters are 1280&times;1280 @ 60fps, circular-masked on the glasses, kept untouched in
  <code>nico_downloads/</code>. Exports go to <code>nico_downloads/exports/</code>.<br>
  Spectacles&nbsp;2 protocol &amp; ProofVM: Created by Leon M'laiel (Cynostial).
  Copyright &copy; 2026 Leon M'laiel.
  (<a href="https://github.com/Cynostial" target="_blank" rel="noopener">github.com/Cynostial</a>) &mdash; CPAL-1.0.
</footer>
<script>
const $ = s => document.querySelector(s);
let autosync = true, syncing = false;

function fmtDur(d){ if(d==null) return "-"; const m=Math.floor(d/60), s=Math.round(d%60); return m+":"+String(s).padStart(2,"0"); }

async function refreshStatus(){
  try{
    const r = await fetch("/api/status"); const s = await r.json();
    $("#s-batt").textContent = s.battery_pct==null ? "-" : s.battery_pct+"%";
    $("#s-chg").textContent  = s.charging==null ? "-" : (s.charging ? "yes" : "no");
    $("#s-chg").style.color  = s.charging ? "var(--good)" : "var(--dim)";
    $("#s-stor").textContent = s.storage_free_pct==null ? "-" : s.storage_free_pct+"%";
    $("#s-fw").textContent   = s.firmware || "-";
    autosync = !!s.autosync; syncing = !!s.syncing;
    $("#autosw").classList.toggle("on", autosync);
    $("#live").classList.toggle("on", s.updated!=null);
    $("#syncbtn").disabled = syncing;
    $("#syncbtn").textContent = syncing ? "Syncing..." : "Sync Now";
  }catch(e){}
}
async function refreshLog(){
  try{ const r=await fetch("/api/log"); const j=await r.json();
    const el=$("#log"); el.textContent=(j.log||[]).join("\\n"); el.scrollTop=el.scrollHeight; }catch(e){}
}
function exLinks(c){ return (c.exports||[]).map(n=>`<a href="/export/${n}" download>${n}</a>`).join(""); }
function clipCard(c){
  const d=document.createElement("div"); d.className="card"; d.dataset.id=c.id;
  const opts=["16:9","4:3","1:1","9:16"].map(r=>`<option value="${r}">${r}</option>`).join("");
  const exlinks=exLinks(c);
  d.innerHTML=`
    <video controls preload="metadata" poster="${c.thumb?('/thumb/'+c.id+'.jpg'):''}">
      <source src="/media/${c.id}.mp4" type="video/mp4"></video>
    <div class="meta">
      <div class="cid">${c.id}</div>
      <div class="sub">${c.date} &middot; ${c.size_mb} MB &middot; ${fmtDur(c.duration)}</div>
    </div>
    <div class="exp">
      <div class="row">
        <select class="ratio">${opts}</select>
        <label class="cb"><input type="checkbox" class="up"> 1080p</label>
        <label class="cb"><input type="checkbox" class="dw"> De-fisheye</label>
        <button class="exp-btn">Export</button>
        <button class="open-btn" title="Open exports folder">Folder</button>
      </div>
      <div class="jobmsg"></div>
      <div class="exlist">${exlinks}</div>
    </div>`;
  d.querySelector(".exlist").dataset.links=exlinks;
  const btn=d.querySelector(".exp-btn"), msg=d.querySelector(".jobmsg");
  btn.onclick=async()=>{
    btn.disabled=true; msg.className="jobmsg run"; msg.textContent="Exporting...";
    try{
      const body={id:c.id, ratio:d.querySelector(".ratio").value,
                  upscale:d.querySelector(".up").checked, dewarp:d.querySelector(".dw").checked};
      const r=await fetch("/api/export",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body)});
      const j=await r.json();
      if(!r.ok||!j.job_id){ throw new Error(j.error||"export failed"); }
      pollJob(j.job_id, msg, btn);
    }catch(e){ msg.className="jobmsg err"; msg.textContent=String(e.message||e); btn.disabled=false; }
  };
  d.querySelector(".open-btn").onclick=()=>fetch("/api/open-exports",{method:"POST"});
  return d;
}
async function pollJob(id, msg, btn){
  for(let i=0;i<600;i++){
    await new Promise(r=>setTimeout(r,800));
    let j; try{ j=await (await fetch("/api/export/"+id)).json(); }catch(e){ continue; }
    if(j.status==="done"){ msg.className="jobmsg ok"; msg.innerHTML='Done: <a href="/export/'+j.output+'" download>'+j.output+'</a>';
      btn.disabled=false; loadClips(); return; }
    if(j.status==="error"){ msg.className="jobmsg err"; msg.textContent=j.error||"error"; btn.disabled=false; return; }
  }
  msg.className="jobmsg err"; msg.textContent="timed out"; btn.disabled=false;
}
async function loadClips(){
  // Reconcile in place - never wipe the grid, so a playing <video>, an open dropdown,
  // or an in-progress export message survives the periodic refresh.
  try{
    const r=await fetch("/api/clips"); const j=await r.json();
    const grid=$("#grid"); const clips=j.clips||[];
    $("#empty").style.display = clips.length ? "none" : "block";
    const seen=new Set(); let prev=null;
    clips.forEach(c=>{   // clips are newest-first; insert new cards in order, don't disturb existing <video>
      seen.add(String(c.id));
      let card=grid.querySelector('.card[data-id="'+c.id+'"]');
      if(!card){ card=clipCard(c); if(prev) prev.after(card); else grid.prepend(card); }
      else{ const ex=card.querySelector(".exlist"); const links=exLinks(c);
            if(ex.dataset.links!==links){ ex.dataset.links=links; ex.innerHTML=links; } }  // refresh only export links
      prev=card;
    });
    grid.querySelectorAll(".card").forEach(card=>{ if(!seen.has(card.dataset.id)) card.remove(); });
  }catch(e){}
}
$("#syncbtn").onclick=async()=>{
  $("#syncbtn").disabled=true;
  await fetch("/api/sync",{method:"POST"});
  setTimeout(loadClips, 1500);
};
$("#autowrap").onclick=async()=>{
  const next=!autosync;
  await fetch("/api/autosync",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({enabled:next})});
  refreshStatus();
};
setInterval(refreshStatus,3000);
setInterval(refreshLog,3000);
setInterval(loadClips,15000);
refreshStatus(); refreshLog(); loadClips();
</script>
</body>
</html>
"""


# ---------------------------------------------------------------------------
# HTTP handler
# ---------------------------------------------------------------------------
class Handler(BaseHTTPRequestHandler):
    server_version = "NicoStudio/1.0"

    def log_message(self, *a):  # silence default request logging
        pass

    # --- helpers ---
    def _send_json(self, obj, code=200):
        data = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def _send_text(self, text, code=200, ctype="text/html; charset=utf-8"):
        data = text.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _read_body(self):
        try:
            n = int(self.headers.get("Content-Length", 0))
        except ValueError:
            n = 0
        if n <= 0 or n > 65536:  # cap request bodies; our APIs send tiny JSON
            return {}
        try:
            return json.loads(self.rfile.read(n).decode("utf-8") or "{}")
        except Exception:
            return {}

    def _serve_file(self, path: Path, ctype: str, allow_range=False):
        if not path.is_file():
            self._send_text("Not found", 404, "text/plain")
            return
        size = path.stat().st_size
        rng = self.headers.get("Range") if allow_range else None
        if rng:
            m = re.match(r"bytes=(\d*)-(\d*)", rng.strip())
            if m:
                g1, g2 = m.group(1), m.group(2)
                if g1 == "" and g2 != "":          # suffix range: last N bytes
                    start = max(0, size - int(g2)); end = size - 1
                else:
                    start = int(g1) if g1 else 0
                    end = int(g2) if g2 else size - 1
                start = max(0, start); end = min(end, size - 1)
                if start > end:
                    self.send_response(416)
                    self.send_header("Content-Range", f"bytes */{size}")
                    self.end_headers()
                    return
                length = end - start + 1
                self.send_response(206)
                self.send_header("Content-Type", ctype)
                self.send_header("Accept-Ranges", "bytes")
                self.send_header("Content-Range", f"bytes {start}-{end}/{size}")
                self.send_header("Content-Length", str(length))
                self.end_headers()
                with open(path, "rb") as f:
                    f.seek(start)
                    remaining = length
                    while remaining > 0:
                        chunk = f.read(min(256 * 1024, remaining))
                        if not chunk:
                            break
                        try:
                            self.wfile.write(chunk)
                        except (BrokenPipeError, ConnectionResetError):
                            return
                        remaining -= len(chunk)
                return
        # full
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(size))
        if allow_range:
            self.send_header("Accept-Ranges", "bytes")
        self.end_headers()
        with open(path, "rb") as f:
            while True:
                chunk = f.read(256 * 1024)
                if not chunk:
                    break
                try:
                    self.wfile.write(chunk)
                except (BrokenPipeError, ConnectionResetError):
                    return

    # --- routing ---
    def do_GET(self):
        from urllib.parse import urlparse, unquote
        path = unquote(urlparse(self.path).path)
        if path == "/" or path == "/index.html":
            self._send_text(PAGE)
            return
        if path == "/api/status":
            self._send_json(_public_status()); return
        if path == "/api/clips":
            self._send_json({"clips": list_clips_data()}); return
        if path == "/api/log":
            with _state_lock:
                lines = list(LOG)
            self._send_json({"log": lines}); return
        if path.startswith("/api/export/"):
            jid = path[len("/api/export/"):]
            with _state_lock:
                job = dict(JOBS[jid]) if jid in JOBS else None  # copy under lock (worker mutates it)
            if job is None:
                self._send_json({"error": "no such job"}, 404)
            else:
                self._send_json(job)
            return
        if path.startswith("/media/"):
            name = path[len("/media/"):]
            if not CLIP_RE.match(name):
                self._send_text("Bad name", 404, "text/plain"); return
            self._serve_file(OUT_DIR / name, "video/mp4", allow_range=True); return
        if path.startswith("/thumb/"):
            name = path[len("/thumb/"):]
            if not THUMB_RE.match(name):
                self._send_text("Bad name", 404, "text/plain"); return
            self._serve_file(OUT_DIR / name, "image/jpeg"); return
        if path.startswith("/export/"):
            name = path[len("/export/"):]
            if not CLIP_RE.match(name):
                self._send_text("Bad name", 404, "text/plain"); return
            self._serve_file(EXPORTS_DIR / name, "video/mp4", allow_range=True); return
        self._send_text("Not found", 404, "text/plain")

    def _csrf_ok(self) -> bool:
        # Reject cross-origin POSTs (any other web tab hitting /api/sync, /api/open-exports...).
        origin = self.headers.get("Origin")
        return (origin is None) or (origin in ALLOWED_ORIGINS)

    def do_POST(self):
        from urllib.parse import urlparse
        if not self._csrf_ok():
            self._send_json({"error": "forbidden origin"}, 403); return
        path = urlparse(self.path).path
        if path == "/api/sync":
            with _state_lock:
                busy = SYNC["running"]
            if busy:
                self._send_json({"started": False, "error": "already syncing"}); return
            start_sync_thread(manual=True)
            self._send_json({"started": True}); return
        if path == "/api/autosync":
            body = self._read_body()
            with _state_lock:
                AUTOSYNC["enabled"] = bool(body.get("enabled", True))
                enabled = AUTOSYNC["enabled"]
            log(f"Auto-sync {'enabled' if enabled else 'disabled'} from UI.")
            self._send_json({"autosync": enabled}); return
        if path == "/api/export":
            body = self._read_body()
            cid = str(body.get("id", ""))
            ratio = str(body.get("ratio", ""))
            upscale = bool(body.get("upscale"))
            dewarp = bool(body.get("dewarp"))
            if not CLIP_ID_RE.match(cid):
                self._send_json({"error": "invalid clip id"}, 400); return
            if ratio not in nico_pull.CROP_PRESETS:
                self._send_json({"error": "invalid ratio"}, 400); return
            if not (OUT_DIR / f"{cid}.mp4").is_file():
                self._send_json({"error": "clip not found"}, 404); return
            with _state_lock:
                _job_counter[0] += 1
                jid = f"job{_job_counter[0]}"
                JOBS[jid] = {"status": "running", "id": cid, "ratio": ratio,
                             "upscale": upscale, "dewarp": dewarp}
            threading.Thread(target=run_export_job, args=(jid, cid, ratio, upscale, dewarp), daemon=True).start()
            self._send_json({"job_id": jid}); return
        if path == "/api/open-exports":
            EXPORTS_DIR.mkdir(parents=True, exist_ok=True)
            try:
                os.startfile(str(EXPORTS_DIR))  # type: ignore[attr-defined]
            except Exception as e:
                self._send_json({"ok": False, "error": str(e)}); return
            self._send_json({"ok": True}); return
        self._send_text("Not found", 404, "text/plain")


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------
class StudioHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer that blocks Windows SO_REUSEADDR double-binding."""

    allow_reuse_address = os.name != "nt"

    def server_bind(self) -> None:
        if os.name == "nt" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()


def _port_in_use(host: str, port: int) -> bool:
    try:
        with socket.create_connection((host, port), timeout=0.4):
            return True
    except OSError:
        return False


def main() -> int:
    global EXTRA_EXPORT_DIR, ALLOWED_ORIGINS
    ap = argparse.ArgumentParser(description="Nico Studio - local web gallery + auto-sync for Spectacles 2")
    ap.add_argument("--port", type=int, default=DEFAULT_PORT, help="Localhost port (default 8765)")
    ap.add_argument("--no-autosync", action="store_true", help="Disable the background auto-pull loop")
    ap.add_argument("--open-browser", action="store_true", help="Open the default browser once the server is up")
    ap.add_argument("--export-dir", default=None, help="Optional extra folder to mirror exports into (e.g. a cloud-sync path)")
    args = ap.parse_args()

    nico_pull.print_attribution()
    if args.export_dir:
        EXTRA_EXPORT_DIR = Path(args.export_dir)
        log(f"Mirroring exports to: {EXTRA_EXPORT_DIR}")
    AUTOSYNC["enabled"] = not args.no_autosync
    ALLOWED_ORIGINS = {f"http://127.0.0.1:{args.port}", f"http://localhost:{args.port}"}

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    EXPORTS_DIR.mkdir(parents=True, exist_ok=True)

    if not STATE_FILE.exists():
        log("No pairing found - status/pull will be disabled until you run: python nico_pull.py pair")

    if _port_in_use(HOST, args.port):
        print(f"\n  Nico Studio is already running on http://{HOST}:{args.port}.\n"
              f"  Open http://{HOST}:{args.port} in your browser, or close the other window first.\n",
              flush=True)
        return 1

    try:
        httpd = StudioHTTPServer((HOST, args.port), Handler)
    except OSError as e:
        print(f"\n  Could not start on {HOST}:{args.port} - Nico Studio may already be running.\n"
              f"  Open http://{HOST}:{args.port} in your browser, or close the other window first.\n"
              f"  ({e})\n", flush=True)
        return 1

    if AUTOSYNC["enabled"]:
        threading.Thread(target=autosync_loop, daemon=True).start()
    else:
        log("Auto-sync disabled (--no-autosync). Use the Sync Now button.")
    url = f"http://{HOST}:{args.port}"
    print(f"\n  Nico Studio -> {url}\n  (Ctrl+C to stop)\n", flush=True)
    log(f"Serving on {url}")
    if args.open_browser:
        threading.Timer(1.0, lambda: webbrowser.open(url)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping Nico Studio.", flush=True)
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
