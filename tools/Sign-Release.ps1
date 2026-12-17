<#
.SYNOPSIS
    NetSteer 실행 파일과 MSI에 코드 서명을 한다. 서명 인증서가 있는 PC에서 실행한다(CI에서는 하지 않는다).

.DESCRIPTION
    서명 키는 저장소와 빌드 시스템에 두지 않는다(설계 결정). 그래서 서명은 두 단계로 한다.
      1. -PublishFolder로 publish 폴더(artifacts\publish\pc, artifacts\publish\server)의 NetSteer*.exe, netsteer-policy.exe에 서명
      2. installer\build.ps1 -SkipPublish로 서명된 파일로 MSI를 다시 만든 뒤 -Msi로 MSI에 서명
    인증서는 Windows 인증서 저장소(하드웨어 토큰 포함)에서 지문으로 고른다. 타임스탬프를 넣어 인증서가 만료돼도 서명이 유효하게 한다.

.EXAMPLE
    .\Sign-Release.ps1 -Thumbprint 0123... -PublishFolder ..\artifacts\publish\pc, ..\artifacts\publish\server
    ..\installer\build.ps1 -Version 0.5.12 -SkipPublish
    .\Sign-Release.ps1 -Thumbprint 0123... -Msi ..\artifacts\msi\NetSteer-0.5.12.msi, ..\artifacts\msi\NetSteer.Server-0.5.12.msi
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    # 코드 서명 인증서 지문(CurrentUser\My 또는 LocalMachine\My)
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[0-9A-Fa-f]{40}$')]
    [string] $Thumbprint,

    [string[]] $PublishFolder = @(),

    [string[]] $Msi = @(),

    # RFC 3161 타임스탬프 서버(인증서 발급 회사가 알려 준 주소를 쓴다)
    [string] $TimestampUrl = 'http://timestamp.digicert.com',

    # signtool.exe 위치. 비우면 Windows SDK에서 찾는다.
    [string] $SignTool
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not $SignTool) {
    $SignTool = Get-ChildItem -Path "${env:ProgramFiles(x86)}\Windows Kits\10\bin" -Recurse -Filter signtool.exe -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -match '\\x64\\' } | Sort-Object FullName -Descending | Select-Object -First 1 -ExpandProperty FullName
}
if (-not $SignTool -or -not (Test-Path -LiteralPath $SignTool)) {
    throw 'signtool.exe를 찾지 못했습니다. Windows SDK를 설치하거나 -SignTool로 위치를 주세요.'
}

$certificate = Get-ChildItem -Path Cert:\CurrentUser\My, Cert:\LocalMachine\My |
    Where-Object { $_.Thumbprint -eq $Thumbprint.ToUpperInvariant() } | Select-Object -First 1
if (-not $certificate) { throw "지문 $Thumbprint 인 인증서를 인증서 저장소에서 찾지 못했습니다." }
if (-not $certificate.HasPrivateKey) { throw '이 인증서에는 개인 키(또는 연결된 하드웨어 토큰)가 없습니다.' }
if (-not ($certificate.EnhancedKeyUsageList.ObjectId -contains '1.3.6.1.5.5.7.3.3')) { throw '코드 서명용 인증서가 아닙니다(확장 키 사용에 코드 서명이 없음).' }

$files = [System.Collections.Generic.List[string]]::new()
foreach ($folder in $PublishFolder) {
    Get-ChildItem -LiteralPath $folder -File | Where-Object { $_.Name -like 'NetSteer*.exe' -or $_.Name -eq 'netsteer-policy.exe' -or $_.Name -like 'NetSteer*.dll' } |
        ForEach-Object { $files.Add($_.FullName) }
}
foreach ($file in $Msi) { $files.Add((Resolve-Path -LiteralPath $file).Path) }
if ($files.Count -eq 0) { throw '서명할 파일이 없습니다. -PublishFolder나 -Msi를 주세요.' }

foreach ($file in $files) {
    if ($PSCmdlet.ShouldProcess($file, '서명')) {
        & $SignTool sign /sha1 $certificate.Thumbprint /fd SHA256 /tr $TimestampUrl /td SHA256 /d 'NetSteer' $file
        if ($LASTEXITCODE -ne 0) { throw "서명 실패: $file (signtool $LASTEXITCODE)" }
        & $SignTool verify /pa /q $file
        if ($LASTEXITCODE -ne 0) { throw "서명 확인 실패: $file" }
        Write-Host "서명함: $file"
    }
}
