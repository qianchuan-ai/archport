@echo off
cd /d "%~dp0"

set PORT=%~1
if "%PORT%"=="" set PORT=7777

rem ????????????????????
powershell -NoProfile -Command "try{$c=New-Object Net.Sockets.TcpClient;$c.Connect('127.0.0.1',%PORT%);$c.Close();exit 0}catch{exit 1}" >nul 2>nul
if %errorlevel%==0 (
  start "" "http://127.0.0.1:%PORT%"
  exit /b 0
)

set RUNNER=
where pythonw >nul 2>nul && set RUNNER=pythonw
if not defined RUNNER (where python >nul 2>nul && set RUNNER=python)
if not defined RUNNER (
  echo.
  echo  Python not found.
  echo  Install it from https://www.python.org/downloads/
  echo  During setup, check "Add Python to PATH".
  echo.
  pause
  exit /b 1
)

start "" %RUNNER% archport.py --port %PORT%
ping -n 4 127.0.0.1 >nul
start "" "http://127.0.0.1:%PORT%"
exit /b 0
