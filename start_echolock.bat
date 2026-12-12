@echo off
setlocal
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
  echo Creating Python 3.11 virtual environment...
  py -3.11 -m venv .venv
)

call ".venv\Scripts\activate.bat"
pip install -q -r backend\requirements.txt

powershell -NoProfile -Command "$envFile='.env'; $u=$env:OLLAMA_BASE_URL; if(-not $u){$u=$env:OLLAMA_URL}; if(-not $u -and (Test-Path $envFile)){ foreach($line in Get-Content $envFile){ if($line -match '^\s*OLLAMA_BASE_URL\s*=\s*(.+)$'){ $u=$matches[1].Trim().Trim('\"'''); break } } }; if(-not $u){$u='http://127.0.0.1:11434'}; $u=$u.TrimEnd('/'); Write-Host ('Checking Ollama service (' + $u + ')...'); try { Invoke-WebRequest -Uri ($u + '/api/tags') -TimeoutSec 5 -UseBasicParsing | Out-Null; Write-Host ('[OK] Ollama service reachable at ' + $u) } catch { Write-Host ('[WARN] Ollama unreachable at ' + $u + ' (' + $_.Exception.Message + '). Assistant will fall back to deterministic Hybrid RRF mode.') }"

start "ECHOLOCK API" cmd /k "cd /d ""%~dp0"" && call .venv\Scripts\activate.bat && uvicorn app.main:app --app-dir backend --reload --host 127.0.0.1 --port 8000"
start "ECHOLOCK WEB" cmd /k "cd /d ""%~dp0frontend"" && ..\.venv\Scripts\python.exe -m http.server 5173"

timeout /t 3 >nul
start "" "http://localhost:5173"
echo ECHOLOCK launched. UI: http://localhost:5173 | API Docs: http://127.0.0.1:8000/docs
endlocal
