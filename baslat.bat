@echo off
setlocal
cd /d "%~dp0"

if not exist "bin\sitescope-engine.exe" (
    echo [SiteScope] Go motoru derleniyor...
    if not exist "bin" mkdir "bin"
    pushd "engine"
    go build -o "..\bin\sitescope-engine.exe" ".\cmd\sitescope"
    if errorlevel 1 (
        echo [HATA] Go motoru derlenemedi.
        popd
        pause
        exit /b 1
    )
    popd
)

echo [SiteScope] Panel baslatiliyor...
where pythonw >nul 2>&1
if %errorlevel%==0 (
    start "" pythonw "ui\app.py"
    exit /b 0
)
python "ui\app.py"
if errorlevel 1 pause
endlocal
