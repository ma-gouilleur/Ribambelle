# État de la boîte du compte : type de destinataire, règles (masquées comprises),
# transfert, permissions, réglages d'audit de la boîte et du tenant.
# Chargé par exo_session.ps1, qui ouvre la connexion Exchange et appelle
# Invoke-MailboxState pour chaque tâche « mailbox ». Paramètres de la tâche : upn, et
# sources (rattrapage : seules ces sources sont lues ; absent = toutes). Get-User
# (mailbox_recipient) tourne toujours, en premier : son type décide du statut des
# autres sources en échec.
# Lecture seule : uniquement des cmdlets Get-*.
# Messages émis (une ligne JSON chacun, par Emit), une page par source, même vide :
#   {"type":"page","source":"mailbox_rules","records":[...]}
#   {"type":"source_error","source":...,"message":...}   (les autres sources continuent)
# plans_rule = $false sur un source_error : l'échec ne dit rien de la boîte (Get-User,
# Get-OrganizationConfig…), la règle des plans ne s'applique pas.

function Str($v) { if ($null -eq $v) { $null } else { "$v" } }
# La virgule garde un tableau, même vide ou d'un seul élément, au retour de la fonction.
function Strs($v) { return ,@($v | Where-Object { $null -ne $_ } | ForEach-Object { "$_" }) }
# Réglage booléen : un vrai booléen tel quel, le texte « True » / « False » (sans la casse ni les
# espaces autour) converti, toute autre valeur $null (non lue). [bool]'False' vaudrait vrai.
function Bool($v) {
    if ($v -is [bool]) { return $v }
    if ($v -is [string]) {
        $t = $v.Trim()
        if ($t -ieq 'true') { return $true }
        if ($t -ieq 'false') { return $false }
    }
    return $null
}

# Propriétés gardées d'une règle : celles qui disent ce qu'elle fait.
$RuleStrings = @('Identity', 'RuleIdentity', 'Name', 'Description', 'Priority', 'MoveToFolder', 'CopyToFolder', 'MailboxOwnerId')
$RuleBools = @('Enabled', 'DeleteMessage', 'SoftDeleteMessage', 'MarkAsRead', 'StopProcessingRules')
$RuleLists = @('ForwardTo', 'RedirectTo', 'ForwardAsAttachmentTo', 'From', 'SubjectContainsWords', 'BodyContainsWords',
               'SubjectOrBodyContainsWords', 'FromAddressContainsWords', 'HeaderContainsWords', 'RecipientAddressContainsWords')

function Invoke-MailboxState($p) {
    $upn = $p.upn
    $wanted = if ($p.sources) { @($p.sources) } else {
        @('mailbox_recipient', 'mailbox_rules', 'mailbox_forwarding', 'mailbox_permissions', 'mailbox_audit') }
    # Type de destinataire : RecipientTypeDetails tel que Get-User le rend, null si la
    # propriété est absente (la page de Get-User ne documente pas la sortie).
    try {
        $u = @(Invoke-Exo 'Get-User' @{ Identity = $upn })[0]
        if ($null -eq $u) { throw 'aucun objet renvoyé' }
        $prop = $u.PSObject.Properties['RecipientTypeDetails']
        $rtd = if ($null -ne $prop) { Str $prop.Value } else { $null }
        Emit @{ type = 'page'; source = 'mailbox_recipient'; records = @(@{ Identity = Str $u.Identity; RecipientTypeDetails = $rtd }) }
    } catch {
        Emit @{ type = 'source_error'; source = 'mailbox_recipient'; plans_rule = $false; message = "Get-User : $($_.Exception.Message)" }
    }

    if ($wanted -contains 'mailbox_rules') {
        try {
            $rules = @(Invoke-Exo 'Get-InboxRule' @{ Mailbox = $upn; IncludeHidden = $true } | ForEach-Object {
                $r = $_
                $o = @{}
                foreach ($n in $RuleStrings) { $o[$n] = Str $r.$n }
                foreach ($n in $RuleBools) { $o[$n] = Bool $r.$n }
                foreach ($n in $RuleLists) { $o[$n] = Strs $r.$n }
                $o
            })
            Emit @{ type = 'page'; source = 'mailbox_rules'; records = $rules }
        } catch {
            Emit @{ type = 'source_error'; source = 'mailbox_rules'; message = "Get-InboxRule : $($_.Exception.Message)" }
        }
    }

    # Get-Mailbox sert au transfert, à GrantSendOnBehalfTo des permissions et aux réglages d'audit.
    $mbx = $null
    $mbxError = $null
    if (($wanted -contains 'mailbox_forwarding') -or ($wanted -contains 'mailbox_permissions') -or
        ($wanted -contains 'mailbox_audit')) {
        try { $mbx = Invoke-Exo 'Get-Mailbox' @{ Identity = $upn } } catch { $mbxError = $_.Exception.Message }
    }
    if ($wanted -contains 'mailbox_forwarding') {
        if ($mbxError) {
            Emit @{ type = 'source_error'; source = 'mailbox_forwarding'; message = "Get-Mailbox : $mbxError" }
        } else {
            $fwd = @{ Identity = Str $mbx.Identity; PrimarySmtpAddress = Str $mbx.PrimarySmtpAddress;
                      ForwardingSmtpAddress = Str $mbx.ForwardingSmtpAddress; ForwardingAddress = Str $mbx.ForwardingAddress;
                      DeliverToMailboxAndForward = Bool $mbx.DeliverToMailboxAndForward }
            Emit @{ type = 'page'; source = 'mailbox_forwarding'; records = @($fwd) }
        }
    }

    if ($wanted -contains 'mailbox_permissions') { Invoke-MailboxPermissions $upn $mbx $mbxError }
    if ($wanted -contains 'mailbox_audit') { Invoke-MailboxAudit $upn $mbx $mbxError }
}

# Exchange ne donne pas à la session une commande que les rôles du compte n'autorisent pas.
function Why($e) {
    if ($e.Exception -is [System.Management.Automation.CommandNotFoundException]) { return "droit refusé, commande absente de la session ($($e.Exception.Message))" }
    return $e.Exception.Message
}

# Réglages d'audit : la page est toujours émise, avec null pour une lecture en échec ; la
# raison d'un échec donne le résultat de chaque commande. Seul un échec de Get-Mailbox
# laisse la règle des plans décider du statut : un réglage du tenant refusé en même temps
# reste à redemander, même sans boîte.
function Invoke-MailboxAudit($upn, $mbx, $mbxError) {
    # Name : le nom de la boîte, sous lequel l'audit unifié range les commandes qui la visent.
    $rec = @{ Name = $null; AuditOwner = $null; AuditDelegate = $null; DefaultAuditSet = $null; AuditDisabled = $null;
              AuditByPassEnabled = $null; AuditEnabled = $null; UnifiedAuditLogIngestionEnabled = $null }
    $results = @()
    $failed = $false
    $tenantFailed = $false
    if ($mbxError) {
        $results += "Get-Mailbox : $mbxError"; $failed = $true
    } else {
        # Une propriété absente de l'objet reste null (non lue) : une liste vide dirait
        # « MailItemsAccessed absent ».
        foreach ($n in @('AuditOwner', 'AuditDelegate', 'DefaultAuditSet')) {
            $prop = $mbx.PSObject.Properties[$n]
            if ($null -ne $prop -and $null -ne $prop.Value) { $rec[$n] = Strs $prop.Value }
        }
        $prop = $mbx.PSObject.Properties['Name']
        if ($null -ne $prop) { $rec.Name = Str $prop.Value }
        $prop = $mbx.PSObject.Properties['AuditEnabled']
        if ($null -ne $prop) { $rec.AuditEnabled = Bool $prop.Value }
        $results += 'Get-Mailbox : ok'
    }
    try {
        $rec.AuditDisabled = Bool (Invoke-Exo 'Get-OrganizationConfig').AuditDisabled
        $results += 'Get-OrganizationConfig : ok'
    } catch { $results += "Get-OrganizationConfig : $(Why $_)"; $failed = $true; $tenantFailed = $true }
    try {
        $rec.AuditByPassEnabled = Bool (@(Invoke-Exo 'Get-MailboxAuditBypassAssociation' @{ Identity = $upn })[0]).AuditByPassEnabled
        $results += 'Get-MailboxAuditBypassAssociation : ok'
    } catch { $results += "Get-MailboxAuditBypassAssociation : $(Why $_)"; $failed = $true }
    # Exchange Online seulement : Security & Compliance PowerShell rend toujours False.
    try {
        $rec.UnifiedAuditLogIngestionEnabled = Bool (Invoke-Exo 'Get-AdminAuditLogConfig').UnifiedAuditLogIngestionEnabled
        $results += 'Get-AdminAuditLogConfig : ok'
    } catch { $results += "Get-AdminAuditLogConfig : $(Why $_)"; $failed = $true; $tenantFailed = $true }
    Emit @{ type = 'page'; source = 'mailbox_audit'; records = @($rec) }
    if ($failed) {
        Emit @{ type = 'source_error'; source = 'mailbox_audit'; plans_rule = ([bool]$mbxError -and -not $tenantFailed); message = ($results -join ' ; ') }
    }
}

function Invoke-MailboxPermissions($upn, $mbx, $mbxError) {
    # Les trois commandes tournent toutes ; la raison donne le résultat de chacune.
    $perms = @()
    $results = @()
    $failed = $false
    try {
        $perms += @(Invoke-Exo 'Get-MailboxPermission' @{ Identity = $upn } | ForEach-Object {
            @{ Kind = 'MailboxPermission'; User = Str $_.User; AccessRights = Strs $_.AccessRights;
               IsInherited = Bool $_.IsInherited; Deny = Bool $_.Deny }
        })
        $results += 'Get-MailboxPermission : ok'
    } catch { $results += "Get-MailboxPermission : $($_.Exception.Message)"; $failed = $true }
    try {
        $perms += @(Invoke-Exo 'Get-RecipientPermission' @{ Identity = $upn } | ForEach-Object {
            @{ Kind = 'RecipientPermission'; Trustee = Str $_.Trustee; AccessRights = Strs $_.AccessRights;
               IsInherited = Bool $_.IsInherited; AccessControlType = Str $_.AccessControlType }
        })
        $results += 'Get-RecipientPermission : ok'
    } catch { $results += "Get-RecipientPermission : $($_.Exception.Message)"; $failed = $true }
    if ($mbxError) {
        $results += "Get-Mailbox : $mbxError"; $failed = $true
    } else {
        foreach ($t in (Strs $mbx.GrantSendOnBehalfTo)) {
            $perms += @{ Kind = 'SendOnBehalf'; Trustee = $t; AccessRights = @('SendOnBehalf'); IsInherited = $false }
        }
        $results += 'Get-Mailbox : ok'
    }
    if ($failed) {
        Emit @{ type = 'source_error'; source = 'mailbox_permissions'; message = ($results -join ' ; ') }
    } else {
        Emit @{ type = 'page'; source = 'mailbox_permissions'; records = $perms }
    }
}
