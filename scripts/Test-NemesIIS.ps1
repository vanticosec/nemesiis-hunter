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

# 7. Arquivos de saida deixados pelo loader -------------------------------------
Write-Section "Arquivos o_XXXXXX.txt e KB*.tmp em C:\Windows\Temp"
$tmp = Get-ChildItem (Join-Path $env:WINDIR 'Temp') -File |
    Where-Object { ($_.Name -match '^o_[A-Za-z0-9]{6}\.txt$' -or $_.Name -match '^KB\d+\.tmp$' -or $_.Name -in 'gp.exe','svchost.exe','nm-helper.exe') -and $_.CreationTime -ge $PatchDate.AddDays(-2) }
if ($tmp) {
    $tmp | ForEach-Object { Write-Bad "$($_.FullName)  criado em $($_.CreationTime)" }
} else {
    Write-Good "Nenhum artefato conhecido encontrado."
}
$Result.TempArtifacts = @($tmp | Select-Object -ExpandProperty FullName)

Write-Host ""
$Result | ConvertTo-Json -Depth 4 | Out-File -Encoding utf8 (Join-Path $PWD "nemesiis-check-$env:COMPUTERNAME.json")
Write-Host "Resumo salvo em nemesiis-check-$env:COMPUTERNAME.json"
