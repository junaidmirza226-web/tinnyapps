@echo off
title NetGuardian Installer
echo =======================================================
echo          NetGuardian 1-Click Desktop Installer
echo =======================================================
echo.
echo Installing NetGuardian to your PC...
echo.

set "INSTALL_DIR=%LOCALAPPDATA%\NetGuardian"
if not exist "%INSTALL_DIR%" mkdir "%INSTALL_DIR%"

echo [1/3] Copying standalone executable...
copy /Y "%~dp0dist\NetGuardian.exe" "%INSTALL_DIR%\NetGuardian.exe" >nul

echo [2/3] Creating Desktop Shortcuts...
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
    "$ws = New-Object -ComObject WScript.Shell; " ^
    "$desk = [Environment]::GetFolderPath('Desktop'); " ^
    "$sc1 = $ws.CreateShortcut(\"$desk\NetGuardian.lnk\"); " ^
    "$sc1.TargetPath = '%INSTALL_DIR%\NetGuardian.exe'; " ^
    "$sc1.WorkingDirectory = '%INSTALL_DIR%'; " ^
    "$sc1.Description = 'NetGuardian - Real-Time Internet, Router & Wi-Fi Command Center'; " ^
    "$sc1.Save(); " ^
    "$sc2 = $ws.CreateShortcut(\"$desk\NetGuardian Speed Pill.lnk\"); " ^
    "$sc2.TargetPath = '%INSTALL_DIR%\NetGuardian.exe'; " ^
    "$sc2.Arguments = '--pill'; " ^
    "$sc2.WorkingDirectory = '%INSTALL_DIR%'; " ^
    "$sc2.Description = 'NetGuardian Floating Speed Pill HUD'; " ^
    "$sc2.Save();"

echo [3/3] Creating 1-Click Uninstaller...
(
echo @echo off
echo echo Removing NetGuardian...
echo del /Q "%USERPROFILE%\Desktop\NetGuardian.lnk" 2^>nul
echo del /Q "%USERPROFILE%\Desktop\NetGuardian Speed Pill.lnk" 2^>nul
echo rmdir /S /Q "%LOCALAPPDATA%\NetGuardian"
echo NetGuardian uninstalled cleanly.
echo pause
) > "%INSTALL_DIR%\Uninstall_NetGuardian.bat"

echo.
echo =======================================================
echo  SUCCESS! NetGuardian has been installed!
echo  Desktop shortcuts created:
echo    1. NetGuardian (Full Command Center)
echo    2. NetGuardian Speed Pill (Floating Desktop HUD)
echo =======================================================
echo.
pause
