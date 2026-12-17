<#
.SYNOPSIS
    NetSteer가 바꾼 네트워크 설정을 기본값으로 되돌린다(프로그램이 켜지지 않거나 망가졌을 때).

.DESCRIPTION
    1. NetSteer 서비스를 멈추고 자동 시작을 끈다(다시 바꾸지 않게).
    2. NetSteer.Service.exe가 있으면 "reset" 명령으로 저널(바꾼 기록)을 따라 되돌린다.
    3. 실행 파일이 없거나 실패하면(-Fallback을 주어도) 저널 없이 할 수 있는 만큼 지운다.
       - 이름이 "NetSteer:"로 시작하거나 그룹이 "NetSteer"인 방화벽 규칙
       - 표시 이름이 "NetSteer:"로 시작하는 NRPT(이름 해석) 규칙
       - 저널을 읽을 수 있으면 NetSteer가 넣은 경로, 고정한 메트릭(자동으로)
       - 저널을 못 읽으면 물리 네트워크 어댑터의 메트릭을 자동으로
       - DHCP 갱신
    관리자 PowerShell에서 실행한다. -WhatIf를 주면 무엇을 할지 보여 주기만 한다.

.EXAMPLE
    .\Reset-NetSteer.ps1 -WhatIf
.EXAMPLE
    .\Reset-NetSteer.ps1 -Fallback
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
param(
    # 프로그램 폴더(NetSteer.Service.exe 위치)
    [string] $InstallFolder = (Join-Path $env:ProgramFiles 'NetSteer'),

    # 데이터 폴더(journal\journal.json 위치)
    [string] $DataFolder = (Join-Path $env:ProgramData 'NetSteer'),

    # NetSteer.Service.exe reset을 건너뛰고 바로 저널 없는 정리를 한다.
    [switch] $Fallback
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$identity = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $identity.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw '관리자 권한으로 실행하세요(PowerShell을 마우스 오른쪽 단추로 눌러 [관리자 권한으로 실행]).'
}

$problems = [System.Collections.Generic.List[string]]::new()

function Write-Step([string] $Text) { Write-Host "- $Text" }

# 1. 서비스 멈춤
$service = Get-Service -Name 'NetSteer' -ErrorAction SilentlyContinue
if ($service) {
    if ($PSCmdlet.ShouldProcess('NetSteer 서비스', '멈추고 자동 시작 끄기')) {
        Stop-Service -Name 'NetSteer' -Force -ErrorAction SilentlyContinue
        Set-Service -Name 'NetSteer' -StartupType Disabled
        Write-Step '서비스를 멈추고 자동 시작을 껐습니다.'
    }
}
else {
    Write-Step 'NetSteer 서비스가 없습니다.'
}

# 2. 저널을 따라 되돌리기
$exe = Join-Path $InstallFolder 'NetSteer.Service.exe'
$done = $false
if (-not $Fallback -and (Test-Path -LiteralPath $exe)) {
    if ($PSCmdlet.ShouldProcess($exe, 'reset(저널을 따라 기본값으로 복원)')) {
        & $exe reset
        if ($LASTEXITCODE -eq 0) {
            $done = $true
            Write-Step '저널을 따라 기본값으로 복원했습니다.'
        }
        else {
            Write-Warning "NetSteer.Service.exe reset이 실패했습니다(종료 코드 $LASTEXITCODE). 저널 없는 정리를 합니다."
        }
    }
}

# 3. 저널 없이 할 수 있는 만큼
if (-not $done) {
    $rules = @(@(Get-NetFirewallRule -Group 'NetSteer' -ErrorAction SilentlyContinue) +
        @(Get-NetFirewallRule -DisplayName 'NetSteer:*' -ErrorAction SilentlyContinue) |
        Where-Object { $_ } | Sort-Object -Property Name -Unique)
    foreach ($rule in $rules) {
        if ($PSCmdlet.ShouldProcess("방화벽 규칙 $($rule.DisplayName)", '삭제')) {
            try { Remove-NetFirewallRule -Name $rule.Name; Write-Step "방화벽 규칙 삭제: $($rule.DisplayName)" }
            catch { $problems.Add("방화벽 규칙 $($rule.DisplayName): $($_.Exception.Message)") }
        }
    }

    $nrpt = @(Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -like 'NetSteer:*' })
    foreach ($rule in $nrpt) {
        if ($PSCmdlet.ShouldProcess("NRPT 규칙 $($rule.DisplayName)", '삭제')) {
            try { Remove-DnsClientNrptRule -Name $rule.Name -Force; Write-Step "NRPT 규칙 삭제: $($rule.DisplayName)" }
            catch { $problems.Add("NRPT 규칙 $($rule.DisplayName): $($_.Exception.Message)") }
        }
    }

    $journalPath = Join-Path $DataFolder 'journal\journal.json'
    $journal = $null
    if (Test-Path -LiteralPath $journalPath) {
        try { $journal = Get-Content -LiteralPath $journalPath -Raw -Encoding utf8 | ConvertFrom-Json }
        catch { Write-Warning "저널을 읽지 못했습니다: $($_.Exception.Message)" }
    }

    $adapters = @(Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue)
    function Get-IfIndex([string] $AdapterId) {
        $adapter = $adapters | Where-Object { [guid] $_.InterfaceGuid -eq [guid] $AdapterId } | Select-Object -First 1
        if ($adapter) { $adapter.ifIndex } else { $null }
    }

    if ($journal) {
        $routes = @($journal.ownedRoutes) + @($journal.pendingRoutes) | Where-Object { $_ }
        foreach ($route in $routes) {
            $index = Get-IfIndex $route.adapterId
            if ($null -eq $index) { continue }
            $hop = if ($route.PSObject.Properties['nextHop'] -and $route.nextHop) { $route.nextHop } elseif ($route.destination -like '*:*') { '::' } else { '0.0.0.0' }
            $found = Get-NetRoute -DestinationPrefix $route.destination -InterfaceIndex $index -NextHop $hop -ErrorAction SilentlyContinue
            if ($found -and $PSCmdlet.ShouldProcess("경로 $($route.destination) (규칙 $($route.rule))", '삭제')) {
                try { $found | Remove-NetRoute -Confirm:$false; Write-Step "경로 삭제: $($route.destination)" }
                catch { $problems.Add("경로 $($route.destination): $($_.Exception.Message)") }
            }
        }

        $metrics = @($journal.ownedMetrics) + @($journal.pendingMetrics) | Where-Object { $_ }
        foreach ($metric in $metrics) {
            $index = Get-IfIndex $metric.adapterId
            if ($null -eq $index) { continue }
            $family = if ($metric.family -eq 'interNetworkV6') { 'IPv6' } else { 'IPv4' }
            if ($PSCmdlet.ShouldProcess("어댑터 $index ($family)", '메트릭 자동')) {
                try { Set-NetIPInterface -InterfaceIndex $index -AddressFamily $family -AutomaticMetric Enabled; Write-Step "메트릭 자동: 어댑터 $index ($family)" }
                catch { $problems.Add("메트릭 $index ${family}: $($_.Exception.Message)") }
            }
        }
    }
    else {
        foreach ($adapter in @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue)) {
            foreach ($item in @(Get-NetIPInterface -InterfaceIndex $adapter.ifIndex -ErrorAction SilentlyContinue | Where-Object AutomaticMetric -eq 'Disabled')) {
                if ($PSCmdlet.ShouldProcess("$($adapter.Name) ($($item.AddressFamily))", '메트릭 자동')) {
                    try { Set-NetIPInterface -InterfaceIndex $item.ifIndex -AddressFamily $item.AddressFamily -AutomaticMetric Enabled; Write-Step "메트릭 자동: $($adapter.Name) ($($item.AddressFamily))" }
                    catch { $problems.Add("메트릭 $($adapter.Name): $($_.Exception.Message)") }
                }
            }
        }
    }

    if ($PSCmdlet.ShouldProcess('모든 어댑터', 'DHCP 갱신(ipconfig /renew)')) {
        ipconfig /renew | Out-Null
        Write-Step 'DHCP를 갱신했습니다.'
    }
}

Write-Host ''
if ($problems.Count -gt 0) {
    Write-Warning '다음 항목은 지우지 못했습니다:'
    $problems | ForEach-Object { Write-Warning "  $_" }
}

Write-Host 'NetSteer를 다시 켜려면(관리자 PowerShell):'
Write-Host '  Set-Service NetSteer -StartupType Automatic; Start-Service NetSteer'
if ($problems.Count -gt 0) { exit 1 }
