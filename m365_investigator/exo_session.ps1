# Session Exchange Online d'une collecte, lancée par exo_bridge.py sous Windows
# PowerShell 5.1. Une seule connexion, ouverte à la première tâche et partagée par
# toutes les suivantes : repli UAL (exo_search.ps1), état de la boîte
# (exo_mailbox.ps1) et message trace du point d'entrée (exo_trace.ps1). Ainsi, au
# plus une fenêtre de connexion par collecte ou par extraction.
#
# Entrée standard : une tâche par ligne JSON (le jeton n'apparaît pas sur la
# ligne de commande). Champs communs : task (ual_search | mailbox | message_trace), upn, analyst,
# token. Sortie : une ligne JSON par message, en UTF-8 ; chaque tâche se termine
# par {"type":"done"} ou {"type":"error","code":...,"message":...}.
# Une seule tentative de connexion : après un échec (code module_missing ou
# connect_failed), chaque tâche suivante reçoit la même erreur, sans fenêtre.
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

function Emit($obj) { [Console]::Out.WriteLine(($obj | ConvertTo-Json -Compress -Depth 8)) }

# Paramètre d'une commande tel que le détail des appels le montre : date en UTC, liste de textes, booléen ou texte.
function Shown($v) {
    if ($v -is [datetime]) {
        if ($v.Kind -eq 'Local') { $v = $v.ToUniversalTime() }
        return $v.ToString("yyyy-MM-dd'T'HH:mm:ss.FFF'Z'", [Globalization.CultureInfo]::InvariantCulture)
    }
    if ($v -is [array]) { return ,@($v | ForEach-Object { "$_" }) }
    if ($v -is [bool] -or $v -is [int]) { return $v }
    return "$v"
}

# Lance une commande Exchange, annoncée avant et après : exo_bridge.py en fait une ligne du détail des appels
#. « Arrêter » termine ce processus au milieu d'une commande : sans l'annonce d'avant, une
# demande partie chez le client manquerait au détail. $filters : paramètres montrés, ceux de la demande et non ceux d'une
# suite ; $page : rang d'une suite. Seule la connexion ne passe pas par ici.
function Invoke-Exo([string]$name, [hashtable]$params = @{}, [hashtable]$filters = $params, [int]$page = 1) {
    $said = @{}
    foreach ($k in $filters.Keys) { $said[$k] = Shown $filters[$k] }
    Emit @{ type = 'command'; name = $name; params = $said; page = $page; at = (Shown ([datetime]::UtcNow)) }
    $watch = [Diagnostics.Stopwatch]::StartNew()
    try {
        $found = @(& $name @params)
    } catch {
        Emit @{ type = 'command_end'; ok = $false; seconds = [math]::Round($watch.Elapsed.TotalSeconds, 3); message = $_.Exception.Message }
        throw
    }
    Emit @{ type = 'command_end'; ok = $true; seconds = [math]::Round($watch.Elapsed.TotalSeconds, 3); count = @($found | Where-Object { $null -ne $_ }).Count }
    return $found
}

. (Join-Path $PSScriptRoot 'exo_search.ps1')
. (Join-Path $PSScriptRoot 'exo_mailbox.ps1')
. (Join-Path $PSScriptRoot 'exo_trace.ps1')

$session = @{ connected = $false; failure = $null }

function Connect-Once($p) {
    if ($session.connected) { return }
    if ($session.failure) { throw $session.failure.message }
    # module : nom ou chemin du module ; seuls les tests en passent un autre.
    $module = if ($p.module) { $p.module } else { 'ExchangeOnlineManagement' }
    try {
        Import-Module $module -ErrorAction Stop
    } catch {
        $session.failure = @{ code = 'module_missing'; message = "Module ExchangeOnlineManagement absent : $($_.Exception.Message)" }
        throw $session.failure.message
    }
    try {
        if ($p.token) {
            try {
                Connect-ExchangeOnline -AccessToken $p.token -UserPrincipalName $p.analyst -ShowBanner:$false -ErrorAction Stop
                $session.connected = $true
                Emit @{ type = 'info'; message = 'Exchange Online : connecté avec le jeton MSAL (-AccessToken).' }
            } catch {
                Emit @{ type = 'info'; message = "Exchange Online : jeton MSAL refusé ($($_.Exception.Message))." }
            }
        }
        if (-not $session.connected) {
            Emit @{ type = 'auth_prompt'; message = 'Exchange Online : seconde connexion. Une fenêtre de connexion Microsoft s''ouvre sur ce poste, une seule fois pour cette collecte ; elle peut être cachée derrière d''autres fenêtres. Connectez-vous sans tarder avec le compte d''investigation : la fenêtre expire si la saisie traîne. Si Windows propose « Rester connecté à toutes vos applications », répondez « Non, cette application uniquement » : « Oui » enregistre ce poste dans l''Entra du client.' }
            if ($p.analyst) {
                Connect-ExchangeOnline -UserPrincipalName $p.analyst -ShowBanner:$false -ErrorAction Stop
            } else {
                Connect-ExchangeOnline -ShowBanner:$false -ErrorAction Stop
            }
            $session.connected = $true
            Emit @{ type = 'info'; message = 'Exchange Online : connecté.' }
        }
    } catch {
        $session.failure = @{ code = 'connect_failed'; message = "Connexion Exchange Online en échec, sans nouvelle tentative : $($_.Exception.Message)" }
        throw $session.failure.message
    }
}

try {
    while ($null -ne ($line = [Console]::In.ReadLine())) {
        if (-not $line.Trim()) { continue }
        $p = $line | ConvertFrom-Json
        try {
            Connect-Once $p
            switch ($p.task) {
                'ual_search' { Invoke-UalSearch $p }
                'mailbox' { Invoke-MailboxState $p }
                'message_trace' { Invoke-MessageTrace $p }
                default { throw "tâche inconnue : $($p.task)" }
            }
            Emit @{ type = 'done' }
        } catch {
            $code = if ($session.failure) { $session.failure.code } else { $null }
            Emit @{ type = 'error'; code = $code; message = $_.Exception.Message }
        }
    }
} finally {
    if ($session.connected) {
        try { Disconnect-ExchangeOnline -Confirm:$false -ErrorAction SilentlyContinue | Out-Null } catch {}
    }
}
