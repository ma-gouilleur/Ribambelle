# Repli UAL : Search-UnifiedAuditLog via le module ExchangeOnlineManagement.
# Chargé par exo_session.ps1, qui ouvre la connexion Exchange et appelle
# Invoke-UalSearch pour chaque tâche « ual_search ». Paramètres de la tâche :
# upn, start_utc, end_utc, operations, window_hours, result_size, max_results, object_ids.
# object_ids (fichiers partagés) : -ObjectIds, sans -UserIds ; upn absent. Ni l'un ni l'autre : recherche de tout le tenant.
# Messages émis (une ligne JSON chacun, par Emit) :
#   {"type":"info","message":...}  {"type":"page","window":...,"records":[...]}
#   {"type":"window_overflow",...}

function Invoke-UalSearch($p) {
    $start = [datetime]::Parse($p.start_utc, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal)
    $end = [datetime]::Parse($p.end_utc, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal)
    $cursor = $start
    while ($cursor -lt $end) {
        $wEnd = $cursor.AddHours([double]$p.window_hours)
        if ($wEnd -gt $end) { $wEnd = $end }
        $sid = [guid]::NewGuid().ToString()
        $window = "$($cursor.ToString('o'))/$($wEnd.ToString('o'))"
        $collected = 0
        $search = @{ StartDate = $cursor; EndDate = $wEnd; SessionId = $sid;
                     SessionCommand = 'ReturnLargeSet'; ResultSize = [int]$p.result_size }
        # Recherche de tout le tenant : ni l'un ni l'autre. Une option vide n'est pas une option absente, et un résultat vide passerait
        # pour « aucune coupure trouvée ».
        if ($p.object_ids) { $search.ObjectIds = [string[]]$p.object_ids } elseif ($p.upn -is [array]) { $search.UserIds = [string[]]$p.upn } elseif ($p.upn) { $search.UserIds = $p.upn }
        # Période maximale, persistance : seules les opérations demandées.
        if ($p.operations) { $search.Operations = [string[]]$p.operations }
        # Le numéro de session et sa commande ne sont pas des filtres : ils demandent la suite du même résultat.
        $filters = $search.Clone()
        $filters.Remove('SessionId'); $filters.Remove('SessionCommand')
        $page = 0
        while ($true) {
            $page++
            $batch = @(Invoke-Exo 'Search-UnifiedAuditLog' $search $filters $page)
            if ($batch.Count -eq 0) { break }
            $total = $batch[0].ResultCount
            if ($total -gt [int]$p.max_results) {
                Emit @{ type = 'window_overflow'; window = $window; result_count = $total }
                break
            }
            $records = @($batch | ForEach-Object {
                @{ RecordType = "$($_.RecordType)"; CreationDate = $_.CreationDate.ToString('o'); UserIds = $_.UserIds;
                   Operations = $_.Operations; AuditData = $_.AuditData; ResultIndex = $_.ResultIndex;
                   ResultCount = $_.ResultCount; Identity = $_.Identity }
            })
            Emit @{ type = 'page'; window = $window; records = $records }
            # ReturnLargeSet renvoie des données non triées : on compte ce qui est reçu.
            $collected += $batch.Count
            if ($collected -ge $total) { break }
        }
        $cursor = $wEnd
    }
}
