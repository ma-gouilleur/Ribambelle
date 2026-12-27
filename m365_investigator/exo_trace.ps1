# Point d'entrée : message trace via le module ExchangeOnlineManagement (>= 3.7.0).
# Chargé par exo_session.ps1, qui ouvre la connexion Exchange et appelle
# Invoke-MessageTrace pour chaque tâche « message_trace ». Paramètres de la tâche :
# start_utc, end_utc, message_ids (liste) ou recipient, result_size, after (suite).
# Lecture seule : seule cmdlet appelée, Get-MessageTraceV2, une fois par tâche.
# Message émis (une ligne JSON, par Emit), même sans résultat :
#   {"type":"page","records":[...],"next":{"page":2,"end_utc":...,"recipient":...}}
# « Pagination isn't supported in this cmdlet » : quand ResultSize est atteint,
# l'appel suivant reprend avec StartingRecipientAddress et EndDate tirés de la
# dernière ligne (doc de Get-MessageTraceV2). next les donne ; collect.py les rend dans
# after : chaque commande compte dans la limite de Microsoft, une suite aussi
#.

# Propriétés gardées d'une ligne de trace ; leurs noms ne sont pas listés par la doc.
# Received est écrit comme CreationDate dans exo_search.ps1 (format o, sans conversion).
$TraceStrings = @('MessageId', 'MessageTraceId', 'SenderAddress', 'RecipientAddress', 'Subject', 'Status',
                  'FromIP', 'ToIP', 'Size')

function Invoke-MessageTrace($p) {
    $start = [datetime]::Parse($p.start_utc, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal)
    $end = [datetime]::Parse($p.end_utc, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal)
    $size = [int]$p.result_size
    $query = @{ StartDate = $start; EndDate = $end; ResultSize = $size }
    if ($p.message_ids) { $query.MessageId = [string[]]$p.message_ids }
    if ($p.recipient) { $query.RecipientAddress = [string]$p.recipient }
    $filters = $query.Clone()  # une suite se demande avec d'autres bornes : le détail des appels garde celles de la demande
    $page = 1
    if ($p.after) {
        $page = [int]$p.after.page
        # RoundtripKind : la date telle qu'Exchange l'a donnée, fuseau compris ou absent.
        $query.EndDate = [datetime]::Parse($p.after.end_utc, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind)
        $query.StartingRecipientAddress = [string]$p.after.recipient
    }
    $batch = @(Invoke-Exo 'Get-MessageTraceV2' $query $filters $page)
    $records = @($batch | ForEach-Object {
        $r = $_
        $o = @{ Received = $null }
        if ($null -ne $r.Received) { $o.Received = ([datetime]$r.Received).ToString('o') }
        foreach ($n in $TraceStrings) { $o[$n] = if ($null -eq $r.$n) { $null } else { "$($r.$n)" } }
        $o
    })
    $out = @{ type = 'page'; records = $records }
    if ($batch.Count -ge $size) {
        $last = $batch[$batch.Count - 1]
        $out.next = @{ page = $page + 1; end_utc = ([datetime]$last.Received).ToString('o'); recipient = "$($last.RecipientAddress)" }
    }
    Emit $out
}
