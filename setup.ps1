# Crée .venv et installe les dépendances figées.
$ErrorActionPreference = 'Stop'
$python = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'

if (-not (Test-Path $python)) {
    Write-Host 'Création de .venv (Python 3.13)...'
    if (Get-Command py -ErrorAction SilentlyContinue) {
        & py -3.13 -m venv (Join-Path $PSScriptRoot '.venv')
    } else {
        & python -m venv (Join-Path $PSScriptRoot '.venv')
    }
    if ($LASTEXITCODE -ne 0) { Write-Host 'Échec de la création de .venv.' -ForegroundColor Red; exit 1 }
}

$requirements = 'requirements.txt'
& $python -m pip install -r (Join-Path $PSScriptRoot $requirements)
if ($LASTEXITCODE -ne 0) { Write-Host "Échec de l'installation de $requirements." -ForegroundColor Red; exit 1 }
Write-Host 'Environnement prêt. Lancer l''interface : .\start.ps1' -ForegroundColor Green
