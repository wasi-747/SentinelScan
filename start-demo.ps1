# SentinelScan One-Click Demo Launcher (Windows PowerShell)
# Starts: (1) Lab Target Simulator, (2) FastAPI Backend, (3) React Vite Dashboard

$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$PyExe = Join-Path $Root "backend\.venv\Scripts\python.exe"

if (-not (Test-Path $PyExe)) {
    Write-Error "Backend virtual environment not found at $PyExe. Run setup first."
    exit 1
}

Write-Host "Starting SentinelScan Authorized Lab Target Simulator (127.0.0.1)..." -ForegroundColor Cyan
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$Root'; & '$PyExe' demo_target\lab_services.py"

Write-Host "Starting SentinelScan FastAPI Backend (http://127.0.0.1:8000)..." -ForegroundColor Green
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$Root\backend'; & '$PyExe' run.py"

Write-Host "Starting SentinelScan React Dashboard (http://127.0.0.1:5173)..." -ForegroundColor Magenta
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$Root\frontend'; npm run dev"

Write-Host ""
Write-Host "All 3 SentinelScan components launched!" -ForegroundColor Yellow
Write-Host "Open http://127.0.0.1:5173 in your browser." -ForegroundColor Yellow
