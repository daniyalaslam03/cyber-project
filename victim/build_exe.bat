@echo off
rem Build the HSC Victim EXE - run on the HOST (this Windows machine) after installing pyinstaller
rem Usage: build_exe.bat
cd /d "%~dp0"
python -m PyInstaller --noconsole --onefile ^
    --add-data "..\app;app" ^
    --add-data "..\data\sample_attacks.pcap;data" ^
    hsc_victim.spec
echo.
echo Build complete. Copy HSC_Victim.exe to the victim VM (it needs the protected folder path configured).
