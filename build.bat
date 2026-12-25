@echo off
setlocal
cd /d %~dp0
where python >nul 2>nul
if errorlevel 1 (
    echo Python not found. Install it from python.org and tick "Add to PATH".
    exit /b 1
)
python -m pip install -r requirements.txt pyinstaller
if errorlevel 1 exit /b 1
python tests\test_vault.py
if errorlevel 1 exit /b 1
python -m PyInstaller killsis-vault.spec
if errorlevel 1 exit /b 1
copy /y config.example.json dist\config.json >nul
echo Done: dist\killsis-vault.exe
endlocal
