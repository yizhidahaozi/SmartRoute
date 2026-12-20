@echo off
chcp 65001 >nul
cd /d "%~dp0"

echo ============================================
echo  SmartRoute - rebuild single-file EXE
echo ============================================
echo.

python -m PyInstaller --onefile --windowed --clean --noconfirm ^
  --name SmartRoute ^
  --icon smartroute.ico ^
  --add-data "rules.json;." ^
  --add-data "china_ip_list.txt;." ^
  --add-data "smartroute.ico;." ^
  smartroute.py

if errorlevel 1 (
  echo.
  echo [FAILED] check whether python and pyinstaller are installed:
  echo    python -m pip install pyinstaller
  pause
  exit /b 1
)

echo.
echo [OK] dist\SmartRoute.exe
echo Put xray.exe next to it if you want the built-in node feature.
echo.
pause
