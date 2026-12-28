@echo off
setlocal
cd /d "%~dp0"
py -3 --version
if errorlevel 1 (
 echo Python 3.10 or later (x64) is required.
 pause
 exit /b 1
)
py -3 -m pip install --upgrade pip
py -3 -m pip install -r requirements-build.txt
if errorlevel 1 (
 echo Dependency installation failed.
 pause
 exit /b 1
)
if exist build rmdir /s /q build
if exist dist rmdir /s /q dist
if exist ProxyLaunch.spec del /q ProxyLaunch.spec
py -3 -m PyInstaller --noconfirm --clean --onedir --windowed --collect-all tzdata --name ProxyLaunch app.py
if errorlevel 1 (
 echo Build failed. Copy the complete error output.
 pause
 exit /b 1
)
echo Built: dist\ProxyLaunch\ProxyLaunch.exe
pause
