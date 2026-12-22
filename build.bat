@echo off
echo ================================
echo   Shiori - Build
echo ================================
echo.

cd /d "%~dp0"
echo Close Shiori before building.
if not exist .venv\Scripts\python.exe python -m venv .venv
if errorlevel 1 exit /b 1
echo [1/3] Installing libraries...
.venv\Scripts\python.exe -m pip install -r requirements.txt pyinstaller==6.22.3
if %errorlevel% neq 0 (
    echo ERROR: pip install failed
    pause
    exit /b 1
)

echo.
echo [2/3] Building exe...
.venv\Scripts\python.exe -m PyInstaller rss_reader.spec --clean --noconfirm
if %errorlevel% neq 0 (
    echo ERROR: Build failed
    pause
    exit /b 1
)

echo.
echo [3/3] Done!
echo.
echo Output: dist\Shiori.exe (keep librarians next to the exe)
echo.
pause
