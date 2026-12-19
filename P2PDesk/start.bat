@echo off
chcp 65001 >nul
cd /d "%~dp0"

if not exist "index.html" (
    echo [Oshibka] Fajl index.html ne najden!
    echo Ubedites, chto vy RASPАKOVALI ZIP-arhiv v papku, a ne zapustili fajl pryamo iz arhiva.
    pause
    exit /b
)

start "" msedge.exe --app="file:///%CD:\=/%/index.html" --window-size=1000,700 --user-data-dir="%LOCALAPPDATA%\P2PDeskData" --unsafely-treat-insecure-origin-as-secure="file://" --use-fake-ui-for-media-stream
