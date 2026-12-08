@echo off
setlocal
cd /d "%~dp0"
where py >nul 2>nul
if %errorlevel%==0 (
  py -3 -m packproof ui
) else (
  python -m packproof ui
)
if errorlevel 1 (
  echo.
  echo PackProof needs Python 3.10 or newer.
  echo Install Python from https://www.python.org/downloads/ and try again.
  pause
)
endlocal
