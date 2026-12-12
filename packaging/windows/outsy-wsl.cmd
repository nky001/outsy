@echo off
rem Run an outsy command inside the dedicated Outsy WSL distribution.
rem Set OUTSY_DISTRO to use a distribution name other than "outsy".
if "%OUTSY_DISTRO%"=="" (set "OUTSY_DISTRO=outsy")
wsl.exe -d %OUTSY_DISTRO% -u root -- outsy %*
exit /b %ERRORLEVEL%
