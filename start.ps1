$ErrorActionPreference = 'Stop'
$projectPath = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location -LiteralPath $projectPath

if (-not (Get-Command python -ErrorAction SilentlyContinue)) {
    throw 'Python غير مثبت. ثبّت Python 3.11 أو أحدث ثم أعد تشغيل هذا الملف.'
}

if (-not (Test-Path -LiteralPath '.venv\Scripts\python.exe')) {
    python -m venv .venv
}

& .\.venv\Scripts\python.exe -m pip install --upgrade pip
& .\.venv\Scripts\python.exe -m pip install -r requirements.txt

if (-not (Test-Path -LiteralPath '.env')) {
    Copy-Item -LiteralPath '.env.example' -Destination '.env'
    Write-Host 'أنشأت ملف .env. أضف مفاتيح Snap إليه بعد موافقة Snap.' -ForegroundColor Yellow
}

Write-Host 'وهج يعمل محليًا على http://127.0.0.1:8000' -ForegroundColor Green
Write-Host 'أوقف الخادم بالضغط على Ctrl+C.'
& .\.venv\Scripts\python.exe -m uvicorn server:app --host 127.0.0.1 --port 8000
