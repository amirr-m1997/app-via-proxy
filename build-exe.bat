@echo off
setlocal
cd /d "%~dp0"
python --version
if errorlevel 1 (
 echo Python 3.9 or later (x64) is required.
 pause
 exit /b 1
)
python -m pip install --upgrade pip
python -m pip install -r requirements-build.txt
if errorlevel 1 (
 echo Dependency installation failed.
 pause
 exit /b 1
)
if exist build rmdir /s /q build
if exist dist rmdir /s /q dist
if exist ProxyLaunch.spec del /q ProxyLaunch.spec
python -m PyInstaller --noconfirm --clean --onedir --windowed --collect-all tzdata --add-data "assets\Vazirmatn-Regular.ttf;assets" --add-data "assets\Vazirmatn-Bold.ttf;assets" --add-data "assets\OFL.txt;assets" --add-data "assets\_tcl_data;_tcl_data" --add-data "assets\_tk_data;_tk_data" --name ProxyLaunch app.py
if errorlevel 1 (
 echo Build failed. Copy the complete error output.
 pause
 exit /b 1
)
echo Built: dist\ProxyLaunch\ProxyLaunch.exe
pause
