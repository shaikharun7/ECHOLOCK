@echo off
setlocal
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
  echo Creating Python 3.11 virtual environment...
  py -3.11 -m venv .venv
)

call ".venv\Scripts\activate.bat"
pip install -q -r backend\requirements.txt

set "CF_CMD="
where cloudflared >nul 2>&1 && set "CF_CMD=cloudflared"
if not defined CF_CMD if exist "%ProgramFiles(x86)%\cloudflared\cloudflared.exe" set "CF_CMD=%ProgramFiles(x86)%\cloudflared\cloudflared.exe"
if not defined CF_CMD if exist "%ProgramFiles%\cloudflared\cloudflared.exe" set "CF_CMD=%ProgramFiles%\cloudflared\cloudflared.exe"

if not defined CF_CMD (
  echo [ERROR] cloudflared is not installed on this machine.
  echo Run this command in PowerShell to install it:
  echo   winget install --id Cloudflare.cloudflared -e
  pause
  exit /b 1
)

powershell -NoProfile -Command "$envFile='.env'; $u=$env:OLLAMA_BASE_URL; if(-not $u){$u=$env:OLLAMA_URL}; if(-not $u -and (Test-Path $envFile)){ foreach($line in Get-Content $envFile){ if($line -match '^\s*OLLAMA_BASE_URL\s*=\s*(.+)$'){ $u=$matches[1].Trim().Trim('\"'''); break } } }; if(-not $u){$u='http://127.0.0.1:11434'}; $u=$u.TrimEnd('/'); Write-Host ('Checking Ollama endpoint (' + $u + ')...'); try { Invoke-WebRequest -Uri ($u + '/api/tags') -TimeoutSec 5 -UseBasicParsing | Out-Null; Write-Host ('[OK] Ollama reachable at ' + $u) } catch { Write-Host ('[WARN] Ollama unreachable at ' + $u + '. Assistant will fall back to deterministic Hybrid RRF mode.') }"

powershell -NoProfile -Command "try { $r=Invoke-WebRequest -Uri 'http://127.0.0.1:8000/api/health' -TimeoutSec 2 -UseBasicParsing; exit 0 } catch { exit 1 }"
if errorlevel 1 (
  echo Starting ECHOLOCK full-stack server on http://127.0.0.1:8000 ...
  start "ECHOLOCK Server" cmd /k "cd /d ""%~dp0"" && call .venv\Scripts\activate.bat && uvicorn app.main:app --app-dir backend --host 0.0.0.0 --port 8000"
  timeout /t 4 >nul
) else (
  echo [OK] ECHOLOCK server already running on http://127.0.0.1:8000
)

echo.
echo Opening Cloudflare Quick Tunnel to http://localhost:8000 ...
echo Share the generated https://*.trycloudflare.com URL (press Ctrl+C here to close tunnel).
echo.
"%CF_CMD%" tunnel --url http://localhost:8000
endlocal
