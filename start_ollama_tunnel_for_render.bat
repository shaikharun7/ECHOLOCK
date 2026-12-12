@echo off
setlocal
cd /d "%~dp0"

set "CF_CMD="
where cloudflared >nul 2>&1 && set "CF_CMD=cloudflared"
if not defined CF_CMD if exist "%ProgramFiles(x86)%\cloudflared\cloudflared.exe" set "CF_CMD=%ProgramFiles(x86)%\cloudflared\cloudflared.exe"
if not defined CF_CMD if exist "%ProgramFiles%\cloudflared\cloudflared.exe" set "CF_CMD=%ProgramFiles%\cloudflared\cloudflared.exe"

if not defined CF_CMD (
  echo [ERROR] cloudflared is not installed on this machine.
  echo Run this 1-line command in PowerShell first:
  echo   winget install --id Cloudflare.cloudflared -e
  pause
  exit /b 1
)

set "OLLAMA_CMD="
where ollama >nul 2>&1 && set "OLLAMA_CMD=ollama"
if not defined OLLAMA_CMD if exist "%LOCALAPPDATA%\Programs\Ollama\ollama.exe" set "OLLAMA_CMD=%LOCALAPPDATA%\Programs\Ollama\ollama.exe"

powershell -NoProfile -Command "try { Invoke-WebRequest -Uri 'http://127.0.0.1:11434/api/tags' -TimeoutSec 2 -UseBasicParsing | Out-Null; exit 0 } catch { exit 1 }"
if errorlevel 1 (
  if defined OLLAMA_CMD (
    echo Starting local Ollama server on http://127.0.0.1:11434 ...
    start "Ollama Server" /min "%OLLAMA_CMD%" serve
    timeout /t 4 >nul
  ) else (
    echo [ERROR] Local Ollama is not running and ollama.exe was not found.
    pause
    exit /b 1
  )
)

echo.
echo Exposing local Ollama (http://localhost:11434) via Cloudflare Tunnel for Render...
echo Look for the generated https://*.trycloudflare.com URL below:
echo   1. Copy that https://*.trycloudflare.com URL
echo   2. Open Render Dashboard -^> Environment -^> OLLAMA_BASE_URL
echo   3. Paste the URL and click Save Changes (leave this window open while using Render)
echo.
"%CF_CMD%" tunnel --url http://localhost:11434 --http-host-header="localhost:11434"
endlocal
