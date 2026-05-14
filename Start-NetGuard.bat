@echo off
echo ===================================================
echo Welcome to NetGuard AI Network Intrusion Detection
echo ===================================================

echo Activating virtual environment...
if exist "venv\Scripts\activate.bat" (
    call venv\Scripts\activate.bat
)

echo Starting NetGuard Application...
python desktop_app.py

pause
