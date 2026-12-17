<#
.SYNOPSIS
    만든 MSI를 확인한다(CI용, 관리자 권한 필요). 실제 PC에 쓰지 마세요: 설치하고 지운다.

.DESCRIPTION
    1. 등록 토큰(ENROLL_TOKEN), 인증서 비밀번호(CERT_PASSWORD), 사용자 지정 작업 값(RunSetup)이 숨김 속성(MsiHiddenProperties)인지
    2. -Install을 주면 PC MSI를 관리 모드 가짜 값으로 무인 설치 → 서비스·파일·설정·권한·운영자 그룹 확인 → 제거 후 남은 것이 없는지,
       설치·제거 기록에 토큰이 없는지 확인한다. 서버 MSI도 설치해 방화벽 규칙을 확인하고 제거한다.
       서버 주소는 없는 이름(netsteer.invalid)이고 정책이 없어 러너의 네트워크 설정은 바뀌지 않는다.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string] $MsiFolder,

    [switch] $Install
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$pcMsi = Get-ChildItem -LiteralPath $MsiFolder -Filter 'NetSteer-*.msi' | Select-Object -First 1 -ExpandProperty FullName
$serverMsi = Get-ChildItem -LiteralPath $MsiFolder -Filter 'NetSteer.Server-*.msi' | Select-Object -First 1 -ExpandProperty FullName
if (-not $pcMsi -or -not $serverMsi) { throw "$MsiFolder 에 MSI가 없습니다." }

$failures = [System.Collections.Generic.List[string]]::new()
function Check([bool] $Condition, [string] $What) {
    if ($Condition) { Write-Host "  통과: $What" } else { Write-Host "  실패: $What"; $failures.Add($What) }
}

function Get-MsiProperty([string] $Path, [string] $Name) {
    $installer = New-Object -ComObject WindowsInstaller.Installer
    $database = $installer.GetType().InvokeMember('OpenDatabase', 'InvokeMethod', $null, $installer, @($Path, 0))
    $view = $database.GetType().InvokeMember('OpenView', 'InvokeMethod', $null, $database, @("SELECT ``Value`` FROM ``Property`` WHERE ``Property`` = '$Name'"))
    $view.GetType().InvokeMember('Execute', 'InvokeMethod', $null, $view, $null) | Out-Null
    $record = $view.GetType().InvokeMember('Fetch', 'InvokeMethod', $null, $view, $null)
    $value = if ($record) { $record.GetType().InvokeMember('StringData', 'GetProperty', $null, $record, 1) } else { '' }
    $view.GetType().InvokeMember('Close', 'InvokeMethod', $null, $view, $null) | Out-Null
    [Runtime.InteropServices.Marshal]::ReleaseComObject($database) | Out-Null
    return $value
}

Write-Host "== 숨김 속성"
$pcHidden = (Get-MsiProperty $pcMsi 'MsiHiddenProperties') -split ';'
$serverHidden = (Get-MsiProperty $serverMsi 'MsiHiddenProperties') -split ';'
Check ($pcHidden -contains 'ENROLL_TOKEN') 'PC MSI: ENROLL_TOKEN 숨김'
Check ($pcHidden -contains 'RunSetup') 'PC MSI: RunSetup 숨김'
Check ($serverHidden -contains 'CERT_PASSWORD') '서버 MSI: CERT_PASSWORD 숨김'
Check ($serverHidden -contains 'RunSetup') '서버 MSI: RunSetup 숨김'
$secure = (Get-MsiProperty $pcMsi 'SecureCustomProperties') -split ';'
foreach ($name in 'MODE', 'GROUP', 'SERVER_URL', 'ENROLL_TOKEN', 'POLICY_KEYS', 'TRAY_AUTOSTART', 'KEEP_SETTINGS') {
    Check ($secure -contains $name) "PC MSI: $name 보안 속성(무인 설치 값 전달)"
}

# 속성 값에 따옴표가 필요하면 NAME="값"으로 쓴다("NAME=값"처럼 통째로 감싸면 msiexec가 사용법 창을 띄우고 멈춘다).
function Invoke-Msi([string[]] $Arguments, [string] $Log) {
    # Start-Process -Wait는 자식 프로세스까지 기다려 멈출 수 있어, 프로세스만 시간 제한을 두고 기다린다.
    Write-Host ("  [{0:HH:mm:ss}] msiexec {1}" -f (Get-Date), ($Arguments[0..1] -join ' '))
    $process = Start-Process -FilePath msiexec.exe -ArgumentList ($Arguments + @('/qn', '/norestart', '/l*v', "`"$Log`"")) -PassThru
    $null = $process.Handle   # 끝난 뒤 ExitCode를 읽으려면 핸들을 먼저 잡아 둔다.
    if (-not $process.WaitForExit(600000)) {
        Write-Host '  10분 안에 끝나지 않아 멈춥니다. 기록 끝부분:'
        Get-Content -LiteralPath $Log -Tail 80 -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "    $_" }
        Get-Process -Name msiexec, NetSteer* -ErrorAction SilentlyContinue | Format-Table Id, ProcessName, StartTime | Out-String | Write-Host
        Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue
        return -1
    }

    Write-Host ("  [{0:HH:mm:ss}] 종료 코드 {1}" -f (Get-Date), $process.ExitCode)
    return $process.ExitCode
}

function Test-LogHasNoSecret([string] $Log, [string] $Secret, [string] $What) {
    $bytes = [IO.File]::ReadAllBytes($Log)
    $text = [Text.Encoding]::UTF8.GetString($bytes) + [Text.Encoding]::Unicode.GetString($bytes) + [Text.Encoding]::Default.GetString($bytes)
    Check (-not $text.Contains($Secret)) $What
}

if ($Install) {
    $work = Join-Path ([IO.Path]::GetTempPath()) ("netsteer-msi-" + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $work | Out-Null
    $token = 'ci-SECRET-' + [guid]::NewGuid().ToString('N')
    $key = [Security.Cryptography.ECDsa]::Create([Security.Cryptography.ECCurve+NamedCurves]::nistP256)
    $keyFile = Join-Path $work 'ci-key.pub'
    [IO.File]::WriteAllText($keyFile, [Convert]::ToBase64String($key.ExportSubjectPublicKeyInfo()))
    $pin = -join (1..32 | ForEach-Object { '{0:x2}' -f (Get-Random -Maximum 256) })
    $data = Join-Path $env:ProgramData 'NetSteer'
    $program = Join-Path $env:ProgramFiles 'NetSteer'
    $installLog = Join-Path $work 'pc-install.log'
    $removeLog = Join-Path $work 'pc-uninstall.log'

    Write-Host "== PC MSI 무인 설치(관리 모드, 가짜 서버)"
    $code = Invoke-Msi @('/i', "`"$pcMsi`"", 'MODE=managed', 'GROUP=ci', 'SERVER_URL=https://netsteer.invalid:8443', "SERVER_PIN=$pin",
        "ENROLL_TOKEN=$token", "POLICY_KEYS=`"$keyFile`"", 'TRAY_AUTOSTART=0', "OPERATORS=`"$env:COMPUTERNAME\$env:USERNAME`"") $installLog
    Check ($code -eq 0) "설치 종료 코드 0 (받은 값 $code)"
    if ($code -ne 0) {
        Get-Content -LiteralPath $installLog -ErrorAction SilentlyContinue | Select-String -Pattern 'NetSteer|Return value 3|error' | Select-Object -Last 40 | ForEach-Object { Write-Host $_ }
    }
    else {
        $service = Get-Service -Name 'NetSteer' -ErrorAction SilentlyContinue
        Check ($null -ne $service) '서비스 NetSteer 등록'
        Check ($service -and $service.StartType -eq 'Automatic') '서비스 자동 시작'
        Check (Test-Path (Join-Path $program 'NetSteer.exe')) '설정 프로그램 설치'
        Check (Test-Path (Join-Path $program 'netsteer-policy.exe')) '서명 도구 설치'
        Check (Test-Path (Join-Path $program 'Reset-NetSteer.ps1')) '복구 스크립트 설치'
        $config = Join-Path $data 'config.json'
        Check ((Test-Path $config) -and (Get-Content -Raw $config) -match '"ci"') 'config.json에 그룹'
        Check (@(Get-ChildItem -Path (Join-Path $data 'keys') -Filter *.pub -ErrorAction SilentlyContinue).Count -eq 1) '공개 키 저장'
        $tokenFile = Join-Path $data 'enrollment-token.txt'
        if (Test-Path $tokenFile) {
            $acl = Get-Acl -LiteralPath $tokenFile
            Check (-not ($acl.Access | Where-Object { $_.IdentityReference.Value -match 'Users$' })) '등록 토큰 파일에 Users 권한 없음'
        }
        else {
            Write-Host '  참고: 등록 토큰 파일이 이미 없습니다(서비스가 읽고 지웠을 수 있음).'
        }
        $rootAcl = Get-Acl -LiteralPath $data
        Check ($rootAcl.AreAccessRulesProtected) '데이터 폴더 상속 끊김'
        Check ($null -eq (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name NetSteer -ErrorAction SilentlyContinue)) 'TRAY_AUTOSTART=0이면 자동 시작 없음'
        net.exe localgroup 'NetSteer Operators' | Out-Null
        Check ($LASTEXITCODE -eq 0) '운영자 그룹 생성'
        Test-LogHasNoSecret $installLog $token '설치 기록에 토큰 없음'

        Write-Host "== PC MSI 제거"
        $code = Invoke-Msi @('/x', "`"$pcMsi`"") $removeLog
        Check ($code -eq 0) "제거 종료 코드 0 (받은 값 $code)"
        Check ($null -eq (Get-Service -Name 'NetSteer' -ErrorAction SilentlyContinue)) '서비스 삭제'
        Check (-not (Test-Path $program)) '프로그램 폴더 삭제'
        Check (-not (Test-Path $data)) '데이터 폴더 삭제'
        net.exe localgroup 'NetSteer Operators' 2>&1 | Out-Null
        Check ($LASTEXITCODE -ne 0) '운영자 그룹 삭제'
        Test-LogHasNoSecret $removeLog $token '제거 기록에 토큰 없음'
        Get-Content -LiteralPath $removeLog | Select-String -Pattern 'NetSteer:' | ForEach-Object { Write-Host "    $_" }
    }

    Write-Host "== 서버 MSI 무인 설치"
    $serverLog = Join-Path $work 'server-install.log'
    $code = Invoke-Msi @('/i', "`"$serverMsi`"", 'ADMIN_RANGES=10.99.0.0/24', 'SERVER_NAMES=netsteer.ci') $serverLog
    Check ($code -eq 0) "서버 설치 종료 코드 0 (받은 값 $code)"
    if ($code -ne 0) {
        Get-Content -LiteralPath $serverLog -ErrorAction SilentlyContinue | Select-String -Pattern 'NetSteer|Return value 3|error' | Select-Object -Last 40 | ForEach-Object { Write-Host $_ }
    }
    else {
        Check ($null -ne (Get-Service -Name 'NetSteer.Server' -ErrorAction SilentlyContinue)) '서버 서비스 등록'
        $agentRule = Get-NetFirewallRule -DisplayName 'NetSteer Server - PC API' -ErrorAction SilentlyContinue
        $adminRule = Get-NetFirewallRule -DisplayName 'NetSteer Server - Admin site' -ErrorAction SilentlyContinue
        Check ($null -ne $agentRule) '방화벽: PC 연결 규칙'
        Check ($adminRule -and (($adminRule | Get-NetFirewallAddressFilter).RemoteAddress -join ',') -match '10\.99\.0\.0') '방화벽: 관리 화면은 허용 대역만'
        Check ($adminRule -and (($adminRule | Get-NetFirewallPortFilter).LocalPort) -eq '9443') '방화벽: 관리 화면 포트 9443'

        Write-Host "== 서버 MSI 제거"
        $code = Invoke-Msi @('/x', "`"$serverMsi`"") (Join-Path $work 'server-uninstall.log')
        Check ($code -eq 0) "서버 제거 종료 코드 0 (받은 값 $code)"
        Check ($null -eq (Get-Service -Name 'NetSteer.Server' -ErrorAction SilentlyContinue)) '서버 서비스 삭제'
        Check ($null -eq (Get-NetFirewallRule -DisplayName 'NetSteer Server - PC API' -ErrorAction SilentlyContinue)) '방화벽 규칙 삭제'
        Check (Test-Path (Join-Path $env:ProgramData 'NetSteer\Server')) '서버 데이터 폴더는 남김'
    }

    $logs = Join-Path (Split-Path -Parent ([IO.Path]::GetFullPath($MsiFolder))) 'logs'
    New-Item -ItemType Directory -Force -Path $logs | Out-Null
    Copy-Item -Path (Join-Path $work '*.log') -Destination $logs -ErrorAction SilentlyContinue
}

if ($failures.Count -gt 0) {
    throw "확인 실패 $($failures.Count)건: $($failures -join '; ')"
}
Write-Host '모두 통과'
# 마지막 net.exe(그룹이 없음을 확인)의 종료 코드가 남지 않게 성공으로 끝낸다.
exit 0
