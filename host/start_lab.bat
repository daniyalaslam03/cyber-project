@echo off
setlocal
cd /d "%~dp0\.."
if not exist ".venv\Scripts\python.exe" (
  echo Creating virtual environment...
  py -3 -m venv .venv
  if errorlevel 1 goto :error
)
call ".venv\Scripts\activate.bat"
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
if errorlevel 1 goto :error
 echo.
echo HSC needs packet-capture permission. Run this batch file from an Administrator terminal.
python host\launch_hsc_host.py
exit /b %errorlevel%
:error
echo Setup or launch failed. Read docs\HOST_ONLY_LAB_SETUP.md.
pause
exit /b 1
