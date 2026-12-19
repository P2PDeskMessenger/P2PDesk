@echo off
cd /d "%~dp0"
start "" msedge.exe --app="file:///%CD:\=/%/index.html" --window-size=1000,700 --user-data-dir="%LOCALAPPDATA%\P2PDeskData" --unsafely-treat-insecure-origin-as-secure="file://" --use-fake-ui-for-media-stream
