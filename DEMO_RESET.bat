@echo off
echo [!] Cleaning up Deep Defender Environment...
taskkill /F /IM python.exe /T >nul 2>&1
netsh advfirewall reset
echo [OK] All Python processes killed.
echo [OK] Windows Firewall reset to defaults.
echo.
echo You are ready for a clean Demo!
pause