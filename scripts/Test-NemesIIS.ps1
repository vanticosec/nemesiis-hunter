<#
.SYNOPSIS
    Checagem local de exposicao e de sinais de exploracao do NemesIIS (CVE-2026-142748).

.DESCRIPTION
    Rode em cada servidor Windows que hospeda ASP.NET sobre .NET Framework no IIS.
    O script nao altera nada por padrao. Ele:

      1. Verifica se o IIS e o ASP.NET 4.x/3.5 estao instalados.
      2. Lista as versoes do .NET Framework presentes.
      3. Mostra as atualizacoes instaladas a partir de 08/12/2026 (data da correcao).
      4. Verifica se ha reinicio pendente. A correcao so vale depois do reboot.
      5. Localiza os default.aspx dormentes do aspnet_webadmin dentro do WinSxS,
         que sao o alvo das requisicoes observadas em ataques.
      6. Procura processos filhos suspeitos do w3wp.exe no Sysmon (evento 1)
         e no log de Seguranca (evento 4688), se existirem.
      7. Procura os marcadores das campanhas (NEMESIIS-END e afins) em comandos,
         scripts PowerShell (4104) e arquivos temporarios.
      8. Procura artefatos, hashes de IOC, webshells, persistencia e machineKey explicita.

    Com -EnableAudit, adiciona uma SACL de leitura nesses default.aspx e liga a
    auditoria de Sistema de Arquivos. A partir dai, o evento 4663 com o w3wp.exe
    lendo um desses arquivos vira o sinal mais forte de tentativa de exploracao.

.PARAMETER EnableAudit
    Liga auditoria de leitura nos default.aspx do aspnet_webadmin. Exige administrador.

.PARAMETER Days
    Janela de busca de eventos de processo, em dias. Padrao: 7.

.EXAMPLE
    .\Test-NemesIIS.ps1

.EXAMPLE
    .\Test-NemesIIS.ps1 -EnableAudit -Days 14

.NOTES
    Vantico | https://vantico.com.br | Licenca MIT
    Versao 1.1 (10/12/2026): marcadores NEMESIIS-END e afins, artefatos e persistencia das campanhas.
    A confirmacao final do patch e a KB publicada pela Microsoft para o seu sistema.
    Consulte a pagina da CVE-2026-142748 no Microsoft Security Update Guide.
#>
[CmdletBinding()]
param(
    [switch]$EnableAudit,
    [int]$Days = 7
)

$ErrorActionPreference = 'SilentlyContinue'
$PatchDate = Get-Date '2026-12-08'
$Result = [ordered]@{}

function Write-Section($t) { Write-Host ""; Write-Host "== $t ==" -ForegroundColor Cyan }
function Write-Bad($t)  { Write-Host "  [!] $t" -ForegroundColor Red }
function Write-Warn($t) { Write-Host "  [?] $t" -ForegroundColor Yellow }
function Write-Good($t) { Write-Host "  [ok] $t" -ForegroundColor Green }

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
           ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Write-Warn "Rodando sem privilegio de administrador. Algumas checagens ficam incompletas." }

# 1. IIS e ASP.NET -------------------------------------------------------------
Write-Section "IIS e ASP.NET"
$iis = Get-Service W3SVC
if ($iis) {
    Write-Host "  W3SVC: $($iis.Status)"
    $Result.IIS = $true
} else {
    Write-Good "Servico do IIS (W3SVC) nao encontrado. O servidor provavelmente nao e alvo."
    $Result.IIS = $false
}

$aspFeatures = @()
if (Get-Command Get-WindowsFeature) {
    $aspFeatures = Get-WindowsFeature Web-Asp-Net, Web-Asp-Net45, NET-Framework-Core |
        Where-Object Installed | Select-Object -ExpandProperty Name
} elseif (Get-Command Get-WindowsOptionalFeature) {
    $aspFeatures = Get-WindowsOptionalFeature -Online |
        Where-Object { $_.State -eq 'Enabled' -and $_.FeatureName -match 'ASPNET' } |
        Select-Object -ExpandProperty FeatureName
}
if ($aspFeatures) {
    Write-Bad ("ASP.NET classico habilitado: " + ($aspFeatures -join ', '))
} else {
    Write-Good "Nenhum recurso de ASP.NET classico encontrado."
}
$Result.AspNetFeatures = $aspFeatures

# 2. Versoes do .NET Framework -------------------------------------------------
Write-Section ".NET Framework"
$ndp = 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP'
$v4 = Get-ItemProperty "$ndp\v4\Full"
if ($v4) {
    $rel = [int]$v4.Release
    $name = switch ($rel) {
        { $_ -ge 533320 } { '4.8.1'; break }
        { $_ -ge 528040 } { '4.8'; break }
        { $_ -ge 461808 } { '4.7.2'; break }
        { $_ -ge 461308 } { '4.7.1'; break }
        { $_ -ge 460798 } { '4.7'; break }
        { $_ -ge 394802 } { '4.6.2'; break }
        default { "anterior a 4.6.2 (release $rel)" }
    }
    Write-Host "  .NET Framework 4.x: $name (release $rel, versao $($v4.Version))"
    $Result.NetFx4 = $name
}
$v35 = Get-ItemProperty "$ndp\v3.5"
if ($v35.Install -eq 1) {
    Write-Host "  .NET Framework 3.5: instalado (SP $($v35.SP))"
    $Result.NetFx35 = $true
}

$sysweb = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\System.Web.dll'
if (Test-Path $sysweb) {
    $fv = (Get-Item $sysweb).VersionInfo.FileVersion
    $ft = (Get-Item $sysweb).LastWriteTime
    Write-Host "  System.Web.dll: $fv (modificado em $($ft.ToString('yyyy-MM-dd')))"
    if ($ft -lt $PatchDate) {
        Write-Warn "System.Web.dll nao foi alterado desde a correcao de 08/12/2026."
    }
    $Result.SystemWeb = @{ Version = $fv; Modified = $ft }
}

# 3. Atualizacoes ---------------------------------------------------------------
Write-Section "Atualizacoes instaladas desde $($PatchDate.ToString('dd/MM/yyyy'))"
$hf = Get-HotFix | Where-Object { $_.InstalledOn -ge $PatchDate } | Sort-Object InstalledOn
if ($hf) {
    $hf | ForEach-Object { Write-Host "  $($_.HotFixID)  $($_.Description)  $($_.InstalledOn.ToString('yyyy-MM-dd'))" }
    Write-Warn "Confira se a KB do .NET Framework de dezembro/2026 para o seu sistema esta na lista."
} else {
    Write-Bad "Nenhuma atualizacao instalada desde a data da correcao."
}
$Result.HotfixesSincePatch = @($hf | Select-Object -ExpandProperty HotFixID)

# 4. Reinicio pendente ----------------------------------------------------------
Write-Section "Reinicio pendente"
$pending = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
           (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or
           ((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager').PendingFileRenameOperations)
if ($pending) {
    Write-Bad "Ha reinicio pendente. A correcao do NemesIIS so passa a valer depois do reboot."
} else {
    Write-Good "Nenhum reinicio pendente."
}
$Result.RebootPending = [bool]$pending

# 5. Alvos dormentes no WinSxS --------------------------------------------------
Write-Section "default.aspx do aspnet_webadmin no WinSxS"
$winsxs = Join-Path $env:WINDIR 'WinSxS'
$targets = Get-ChildItem $winsxs -Directory -Filter '*webadmin*' |
    ForEach-Object { Get-ChildItem $_.FullName -Recurse -File -Filter 'default.aspx' }
if ($targets) {
    $targets | ForEach-Object { Write-Host "  $($_.FullName)" }
    Write-Warn "Esses arquivos sao o alvo das requisicoes de exploracao. Nao os apague: o WinSxS e gerenciado pelo Windows."
} else {
    Write-Host "  Nenhum encontrado."
}
$Result.WinSxsTargets = @($targets | Select-Object -ExpandProperty FullName)

if ($EnableAudit) {
    if (-not $isAdmin) {
        Write-Bad "-EnableAudit exige administrador."
    } elseif ($targets) {
        Write-Section "Ligando auditoria de leitura"
        auditpol /set /subcategory:"{0CCE921D-69AE-11D9-BED3-505054503030}" /success:enable | Out-Null
        foreach ($t in $targets) {
            try {
                $acl = Get-Acl $t.FullName -Audit
                $rule = New-Object System.Security.AccessControl.FileSystemAuditRule(
                    'Everyone', 'ReadData', 'None', 'None', 'Success')
                $acl.AddAuditRule($rule)
                Set-Acl -Path $t.FullName -AclObject $acl -ErrorAction Stop
                Write-Good "SACL aplicada: $($t.FullName)"
            } catch {
                Write-Bad "Falhou em $($t.FullName): $($_.Exception.Message)"
            }
        }
        Write-Host "  Monitore o evento 4663 no log de Seguranca com ProcessName terminando em w3wp.exe."
    }
}

# 6. Processos filhos do w3wp.exe ----------------------------------------------
Write-Section "Processos suspeitos iniciados pelo w3wp.exe (ultimos $Days dias)"
$since = (Get-Date).AddDays(-$Days)
$childPattern = '\\(vbc|csc|cmd|powershell|pwsh|whoami|hostname|certutil|net1?|ipconfig|tasklist|netstat|curl|bitsadmin|rundll32|mshta)\.exe$'
$hits = @()

$sysmon = Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 1; StartTime = $since }
foreach ($e in $sysmon) {
    $x = [xml]$e.ToXml()
    $d = @{}; $x.Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
    if ($d.ParentImage -match '\\w3wp\.exe$' -and $d.Image -match $childPattern) {
        $hits += [pscustomobject]@{ Time = $e.TimeCreated; Source = 'Sysmon 1'; Image = $d.Image; CommandLine = $d.CommandLine }
    }
}

$sec = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4688; StartTime = $since }
foreach ($e in $sec) {
    $x = [xml]$e.ToXml()
    $d = @{}; $x.Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
    if ($d.ParentProcessName -match '\\w3wp\.exe$' -and $d.NewProcessName -match $childPattern) {
        $hits += [pscustomobject]@{ Time = $e.TimeCreated; Source = 'Security 4688'; Image = $d.NewProcessName; CommandLine = $d.CommandLine }
    }
}

if ($hits) {
    $hits | Sort-Object Time | Format-Table -AutoSize -Wrap
    Write-Bad "O w3wp.exe abriu processos que nao deveria. Trate como possivel comprometimento."
    Write-Host "  Lembre: vbc.exe pode aparecer em compilacao legitima. Cruze com os logs do IIS no mesmo horario."
} elseif (-not $sysmon -and -not $sec) {
    Write-Warn "Sem Sysmon e sem eventos 4688 no periodo. Ative um dos dois para ter essa visibilidade."
} else {
    Write-Good "Nenhum processo filho suspeito do w3wp.exe no periodo."
}
$Result.SuspiciousChildren = $hits.Count

# 7. Marcadores das campanhas em linhas de comando e scripts ---------------------
Write-Section "Marcadores NEMESIIS em comandos e scripts (ultimos $Days dias)"
# NEMESIIS-END, NEMESIIS-RCE, NEMESIIS-CMD-BEGIN/END, NEMESIISvbs, __NEMESIIS_DONE__,
# NEMESISEND9F3A, ENDNMSS, __NEM_ e o fingerprint NMS-<12hex>
$markerPattern = '(?i)(NEMESIIS|NEMESISEND|ENDNMSS|__NEM_|NMS-[0-9a-f]{12})'
$markerHits = @()
foreach ($e in $sysmon) {
    $x = [xml]$e.ToXml(); $d = @{}; $x.Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
    if ($d.CommandLine -match $markerPattern) {
        $markerHits += [pscustomobject]@{ Time = $e.TimeCreated; Source = 'Sysmon 1'; Detail = $d.CommandLine }
    }
}
foreach ($e in $sec) {
    $x = [xml]$e.ToXml(); $d = @{}; $x.Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
    if ($d.CommandLine -match $markerPattern) {
        $markerHits += [pscustomobject]@{ Time = $e.TimeCreated; Source = 'Security 4688'; Detail = $d.CommandLine }
    }
}
$sb = Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-PowerShell/Operational'; Id = 4104; StartTime = $since }
foreach ($e in $sb) {
    if ($e.Message -match $markerPattern -or $e.Message -match '(?i)machineKey|AutoGenKeys|s_autogenKeys') {
        $markerHits += [pscustomobject]@{ Time = $e.TimeCreated; Source = 'PowerShell 4104'; Detail = ($e.Message.Substring(0, [Math]::Min(300, $e.Message.Length))) }
    }
}
if ($markerHits) {
    $markerHits | Sort-Object Time | Format-Table -AutoSize -Wrap
    Write-Bad "Marcadores das campanhas encontrados. O servidor executou comandos do atacante."
} else {
    Write-Good "Nenhum marcador encontrado nos eventos disponiveis."
}
$Result.MarkerHits = $markerHits.Count

# 8. Arquivos de saida e ferramentas deixados nos ataques ------------------------
Write-Section "Arquivos de saida, marcadores em disco e ferramentas conhecidas"
$cutoff = $PatchDate.AddDays(-2)
$tempDirs = @(
    (Join-Path $env:WINDIR 'Temp'),
    (Join-Path $env:WINDIR 'ServiceProfiles\NetworkService\AppData\Local\Temp'),
    (Join-Path $env:WINDIR 'ServiceProfiles\LocalService\AppData\Local\Temp')
) + (Get-ChildItem 'C:\Users' -Directory | ForEach-Object { Join-Path $_.FullName 'AppData\Local\Temp' })
$tempDirs = $tempDirs | Where-Object { Test-Path $_ } | Select-Object -Unique

$namePattern = '^(o|e|o_[A-Za-z0-9]{6}\.txt|nmx_[0-9a-f]{8}\.txt|nem_[0-9a-f]{8}\.txt|n[0-9a-f]{8}\.txt|\.nms_.+\.out|KB\d+\.tmp|gp\.exe|svchost\.exe|svc\.exe|iis2\.exe|conhost\.exe|nm-helper\.exe|p\.ps1|b\.ps1|b\.dat|b\.tmp|p214e94\.ps1|m15\.dll|.+\.b64)$'
$artifacts = @()
foreach ($dir in $tempDirs) {
    Get-ChildItem $dir -File -Force | Where-Object { $_.LastWriteTime -ge $cutoff } | ForEach-Object {
        $f = $_; $why = @()
        if ($f.Name -match $namePattern) { $why += 'nome conhecido' }
        if ($f.Length -lt 2MB -and $f.Extension -in '', '.txt', '.out', '.tmp', '.t') {
            $txt = Get-Content $f.FullName -Raw -ErrorAction SilentlyContinue
            if ($txt -match $markerPattern) { $why += 'contem marcador NEMESIIS' }
        }
        if ($why) { $artifacts += [pscustomobject]@{ Path = $f.FullName; Created = $f.CreationTime; Why = ($why -join ', ') } }
    }
}
foreach ($p in 'C:\ProgramData\winsvc.exe','C:\ProgramData\netsvc','C:\ProgramData\b.bat','C:\ProgramData\d.bat','C:\ProgramData\pwsh.exe','C:\Users\Public\client.exe','C:\Users\Public\b.ps1','C:\Users\Public\b.tmp') {
    if (Test-Path $p) { $artifacts += [pscustomobject]@{ Path = $p; Created = (Get-Item $p -Force).CreationTime; Why = 'caminho citado nos relatorios' } }
}
Get-ChildItem 'C:\ProgramData\Microsoft\Windows\Caches' -Directory -Force | Where-Object { Test-Path (Join-Path $_.FullName 'pythonw.exe') } |
    ForEach-Object { $artifacts += [pscustomobject]@{ Path = $_.FullName; Created = $_.CreationTime; Why = 'pythonw.exe em pasta de cache (implante c2py)' } }
if (Test-Path (Join-Path $env:TEMP 'EdgeComponentStaging')) {
    $artifacts += [pscustomobject]@{ Path = (Join-Path $env:TEMP 'EdgeComponentStaging'); Created = $null; Why = 'Python embutido da cadeia sem arquivo' }
}

# Hashes do CSV de IOCs
$iocCsv = Join-Path $PSScriptRoot '..\iocs\nemesiis_iocs.csv'
$iocHashes = @{}
if (Test-Path $iocCsv) {
    Get-Content $iocCsv | Where-Object { $_ -and -not $_.StartsWith('#') } | ConvertFrom-Csv |
        Where-Object type -eq 'sha256' | ForEach-Object { $iocHashes[$_.value.ToLower()] = $_.context }
}
if ($iocHashes.Count) {
    $exeDirs = $tempDirs + 'C:\ProgramData', 'C:\Users\Public'
    foreach ($dir in $exeDirs) {
        Get-ChildItem $dir -File -Force -Include *.exe,*.dll,*.ps1 -Recurse -Depth 2 |
            Where-Object { $_.LastWriteTime -ge $cutoff -and $_.Length -lt 50MB } | ForEach-Object {
                $h = (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower()
                if ($iocHashes.ContainsKey($h)) {
                    $artifacts += [pscustomobject]@{ Path = $_.FullName; Created = $_.CreationTime; Why = "hash de IOC: $($iocHashes[$h])" }
                }
            }
    }
}
if ($artifacts) {
    $artifacts | Sort-Object Created | Format-Table -AutoSize -Wrap
    Write-Bad "Artefatos compativeis com as campanhas do NemesIIS."
} else {
    Write-Good "Nenhum artefato conhecido encontrado."
}
$Result.Artifacts = @($artifacts | Select-Object -ExpandProperty Path)

# 9. Webshells e testes de escrita nas pastas dos sites --------------------------
Write-Section "Arquivos novos nas pastas dos sites desde $($PatchDate.ToString('dd/MM/yyyy'))"
$roots = @('C:\inetpub\wwwroot')
if (Get-Module -ListAvailable WebAdministration) {
    Import-Module WebAdministration
    $roots += Get-Website | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_.physicalPath) }
}
$roots = $roots | Where-Object { Test-Path $_ } | Select-Object -Unique
$webHits = @()
foreach ($r in $roots) {
    Get-ChildItem $r -Recurse -File -Force | Where-Object {
        ($_.Extension -in '.aspx','.ashx','.asmx','.asp','.config' -and $_.LastWriteTime -ge $PatchDate) -or
        $_.Name -match '^(_vti_[0-9a-f]{6}|w[0-9a-f]{8}|nms_\w+|resp[0-9a-f]+|ant)\.aspx$' -or
        $_.Name -in 'nm.t','zz_probe.txt' -or $_.Name -match '^(nmx_[0-9a-f]{8}|r[0-9a-f]{6})\.txt$'
    } | ForEach-Object { $webHits += [pscustomobject]@{ Path = $_.FullName; Modified = $_.LastWriteTime } }
}
if ($webHits) {
    $webHits | Sort-Object Modified | Format-Table -AutoSize -Wrap
    Write-Warn "Revise cada arquivo. nm.t e zz_probe.txt sao testes de escrita do atacante; .aspx novos podem ser webshell."
} else {
    Write-Good "Nada novo ou suspeito nas pastas dos sites."
}
$Result.WebRootHits = @($webHits | Select-Object -ExpandProperty Path)

# 10. Persistencia ------------------------------------------------------------
Write-Section "Persistencia usada nas campanhas"
$persist = @()
Get-ScheduledTask | Where-Object { $_.TaskName -match '^(WinComponent|WinUpdate|WinWatchdog|c2pytmp|c2sys|MicrosoftEdgeUpdateTask[0-9a-f]{4})$' } |
    ForEach-Object { $persist += "Tarefa agendada: $($_.TaskPath)$($_.TaskName)" }
foreach ($k in 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run','HKCU:\Software\Microsoft\Windows\CurrentVersion\Run') {
    $v = Get-ItemProperty $k
    if ($v.WinComponent) { $persist += "Run key WinComponent em $k -> $($v.WinComponent)" }
}
$startupDirs = @("$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp") +
    (Get-ChildItem 'C:\Users' -Directory | ForEach-Object { Join-Path $_.FullName 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup' })
foreach ($sd in $startupDirs) {
    Get-ChildItem $sd -File -Force | Where-Object { $_.Name -match '^(WinComponent\.lnk|MicrosoftEdgeUpdate\.cmd|[0-9a-f]{8}_svc\.cmd)$' } |
        ForEach-Object { $persist += "Inicializar: $($_.FullName)" }
}
$excl = (Get-MpPreference).ExclusionPath
if ($excl) { $excl | Where-Object { $_ -match '(?i)ProgramData\\netsvc|\\Temp' } | ForEach-Object { $persist += "Exclusao do Defender: $_" } }
Get-LocalUser | Where-Object { $_.Name -like 'svc_iis*' } | ForEach-Object { $persist += "Conta local suspeita: $($_.Name) (senha definida em $($_.PasswordLastSet))" }
$ep = Get-ItemProperty 'HKCU:\Software\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell'
if ($ep.ExecutionPolicy -eq 'Bypass') { $persist += 'ExecutionPolicy Bypass por registro (usado na campanha VBS)' }
if ($persist) {
    $persist | ForEach-Object { Write-Bad $_ }
} else {
    Write-Good "Nenhuma persistencia conhecida encontrada."
}
$Result.Persistence = $persist

# 11. machineKey -------------------------------------------------------------
Write-Section "machineKey do ASP.NET"
$cfgs = @("$env:WINDIR\Microsoft.NET\Framework\v4.0.30319\Config\machine.config",
          "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\Config\machine.config",
          "$env:WINDIR\Microsoft.NET\Framework\v4.0.30319\Config\web.config",
          "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\Config\web.config")
$cfgs += $roots | ForEach-Object { Get-ChildItem $_ -Recurse -Filter web.config -File | Select-Object -ExpandProperty FullName }
$explicit = $cfgs | Where-Object { (Test-Path $_) -and (Select-String -Path $_ -Pattern '<machineKey[^>]+validationKey="[0-9A-Fa-f]' -Quiet) }
if ($explicit) {
    Write-Warn "machineKey explicita em:"; $explicit | ForEach-Object { Write-Host "    $_" }
}
Write-Host "  Se houve qualquer sinal de exploracao, gere machineKey nova (explicita e automatica) e invalide as sessoes."
Write-Host "  A atualizacao do .NET nao troca a chave: uma chave roubada continua valida depois do patch."
$Result.ExplicitMachineKeys = @($explicit)
Write-Host ""
$Result | ConvertTo-Json -Depth 4 | Out-File -Encoding utf8 (Join-Path $PWD "nemesiis-check-$env:COMPUTERNAME.json")
Write-Host "Resumo salvo em nemesiis-check-$env:COMPUTERNAME.json"
