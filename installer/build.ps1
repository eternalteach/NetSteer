<#
.SYNOPSIS
    NetSteer PC MSI와 서버 MSI를 만든다(Windows, .NET SDK 필요. WiX는 NuGet으로 받는다).

.DESCRIPTION
    1. 프로그램을 자체 포함(.NET 런타임 포함, win-x64)으로 publish한다.
       PC: 설정 프로그램(NetSteer.exe), 서명 도구(netsteer-policy.exe), 서비스(NetSteer.Service.exe)를 한 폴더에.
       같은 런타임 파일은 덮어쓰며, 서비스를 마지막에 publish해 서비스가 쓰는 파일이 남게 한다.
       (설정 프로그램이 App.Core를 거쳐 서비스 프로젝트를 참조해, 설정 프로그램 publish에도 서비스 실행 파일이 섞여 나온다.
        그래서 중복 파일 오류를 끄고, 서비스 publish가 그 파일들을 자체 포함판으로 덮어쓴다.)
       복구 스크립트(tools\Reset-NetSteer.ps1)도 같은 폴더에 넣는다.
    2. WiX 5로 MSI를 만든다. 결과: artifacts\msi\NetSteer-<버전>.msi, NetSteer.Server-<버전>.msi
    서명은 하지 않는다. 서명은 인증서가 있는 PC에서 tools\Sign-Release.ps1로 한다(-SkipPublish로 서명된 파일로 다시 만들기).

.EXAMPLE
    .\installer\build.ps1 -Version 0.5.3
#>
[CmdletBinding()]
param(
    # MSI 제품 버전(주.부.빌드, 각각 255, 255, 65535 이하)
    [ValidatePattern('^\d{1,3}\.\d{1,3}\.\d{1,5}$')]
    [string] $Version = '0.5.0',

    [string] $Configuration = 'Release',

    [string] $Output = (Join-Path $PSScriptRoot '..\artifacts'),

    # publish를 건너뛰고 이미 있는(서명한) 파일로 MSI만 다시 만든다.
    [switch] $SkipPublish
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$out = [IO.Path]::GetFullPath($Output)
$pc = Join-Path $out 'publish\pc'
$server = Join-Path $out 'publish\server'
$msi = Join-Path $out 'msi'

function Invoke-Dotnet {
    & dotnet @args
    if ($LASTEXITCODE -ne 0) { throw "dotnet $($args[0]) 실패(종료 코드 $LASTEXITCODE)" }
}

function Publish-Project([string] $Name, [string] $Folder) {
    Write-Host "== publish $Name → $Folder"
    Invoke-Dotnet publish (Join-Path $root "src\$Name\$Name.csproj") -c $Configuration -r win-x64 --self-contained true `
        -o $Folder "-p:Version=$Version" "-p:DebugType=none" "-p:GenerateDocumentationFile=false" "-p:ErrorOnDuplicatePublishOutputFiles=false"
}

if (-not $SkipPublish) {
    foreach ($folder in $pc, $server) {
        if (Test-Path -LiteralPath $folder) { Remove-Item -LiteralPath $folder -Recurse -Force }
    }

    Publish-Project 'NetSteer.App' $pc
    Publish-Project 'NetSteer.PolicyTool' $pc
    Publish-Project 'NetSteer.Service' $pc
    Copy-Item -LiteralPath (Join-Path $root 'tools\Reset-NetSteer.ps1') -Destination $pc
    Publish-Project 'NetSteer.Server' $server
}

foreach ($required in (Join-Path $pc 'NetSteer.Service.exe'), (Join-Path $pc 'NetSteer.exe'), (Join-Path $server 'NetSteer.Server.exe')) {
    if (-not (Test-Path -LiteralPath $required)) { throw "$required 이 없습니다. -SkipPublish 없이 다시 실행하세요." }
}

foreach ($item in @(@{ Project = 'NetSteer.Pc'; Folder = $pc }, @{ Project = 'NetSteer.Server'; Folder = $server })) {
    Write-Host "== MSI $($item.Project)"
    Invoke-Dotnet build (Join-Path $root "installer\$($item.Project)\$($item.Project).wixproj") -c $Configuration `
        "-p:ProductVersion=$Version" "-p:NetSteerPublishDir=$($item.Folder)" "-p:OutputPath=$msi/"
}

Get-ChildItem -LiteralPath $msi -Filter *.msi | ForEach-Object { Write-Host ("{0}  {1:N1} MB" -f $_.FullName, ($_.Length / 1MB)) }
