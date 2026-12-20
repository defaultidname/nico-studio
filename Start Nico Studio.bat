@echo off
rem ============================================================
rem  Start Nico Studio - 1-click launcher
rem  Starts the local web gallery + auto-sync. The app itself
rem  opens the browser once it has actually bound 127.0.0.1:8765
rem  (so you never get a dead tab if the port is busy).
rem ============================================================
cd /d "%~dp0"
echo Starting Nico Studio...  (close this window to stop it)
python "nico_studio.py" --open-browser
rem If startup failed (e.g. port already in use), keep the window open to show why.
if errorlevel 1 pause
exit /b 0
