# Lance l'interface web sur 127.0.0.1 et ouvre le navigateur dès que le serveur répond.
# La configuration suit load_config : variable M365INV_CONFIG, sinon config.toml du dépôt.
param(
    [int]$Port = 8765,
    [switch]$NoBrowser
)

$ErrorActionPreference = 'Stop'
$python = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
$url = "http://127.0.0.1:$Port/"

if (-not (Test-Path $python)) {
    Write-Host 'Environnement absent : lancer d''abord .\setup.ps1' -ForegroundColor Red
    exit 1
}

function Test-Port([int]$p) {
    $client = New-Object System.Net.Sockets.TcpClient
    try { $client.Connect('127.0.0.1', $p); $true } catch { $false } finally { $client.Dispose() }
}

if (Test-Port $Port) {
    Write-Host "Le port $Port est déjà utilisé : une instance tourne peut-être déjà sur $url" -ForegroundColor Yellow
    exit 1
}

$opener = $null
if (-not $NoBrowser) {
    # Le serveur tourne au premier plan ; un job attend qu'il réponde pour ouvrir la page.
    $opener = Start-Job -ArgumentList $Port, $url -ScriptBlock {
        param($p, $u)
        for ($i = 0; $i -lt 120; $i++) {
            $client = New-Object System.Net.Sockets.TcpClient
            try { $client.Connect('127.0.0.1', $p); Start-Process $u; return } catch { Start-Sleep -Milliseconds 250 } finally { $client.Dispose() }
        }
    }
}

Write-Host "Ribambelle sur $url (Ctrl+C pour arrêter)" -ForegroundColor Green
try {
    Push-Location $PSScriptRoot
    & $python -m m365_investigator serve --port $Port
    $code = $LASTEXITCODE
} finally {
    Pop-Location
    if ($opener) { Remove-Job $opener -Force }
}
exit $code
