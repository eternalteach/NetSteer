# NetSteer PC 설치

PC용 설치 파일은 `NetSteer-<버전>.msi` 하나입니다. .NET 런타임이 들어 있어 따로 설치할 것이 없습니다. 설치하면 다음이 생깁니다.

| 항목 | 위치 |
| --- | --- |
| 서비스 `NetSteer`(자동 시작, SYSTEM, 실패하면 1분 뒤 다시 시작) | `C:\Program Files\NetSteer\NetSteer.Service.exe` |
| 설정 프로그램과 트레이 | `C:\Program Files\NetSteer\NetSteer.exe`, 시작 메뉴 "NetSteer" |
| 정책 서명 도구 | `C:\Program Files\NetSteer\netsteer-policy.exe` |
| 복구 스크립트 | `C:\Program Files\NetSteer\Reset-NetSteer.ps1` |
| 설정과 기록 | `C:\ProgramData\NetSteer`(SYSTEM·Administrators만 쓰기, 일반 사용자는 읽기만) |
| 로컬 그룹 "NetSteer Operators" | 이 그룹 사람은 설정 프로그램에서 변경을 적용할 수 있습니다 |

## 빠른 설치 (PC 한 대, 단독 모드)

1. GitHub 저장소의 **Actions** 탭에서 `main`의 최신 성공(초록색) 실행을 엽니다.
2. 아래쪽 **Artifacts**에서 `netsteer-msi`를 받아 압축을 풀고, PC용 `NetSteer-<버전>.msi`를 씁니다. 버전은 `0.5.<실행 번호>`입니다(아래 예는 0.5.40).
3. 관리자 PowerShell에서 그 폴더로 가서 차단을 풀고 설치합니다. 관리자 확인 창은 한 번 뜹니다.

   ```
   Unblock-File .\NetSteer-0.5.40.msi
   msiexec /i NetSteer-0.5.40.msi /l*v netsteer-install.log
   ```

4. `Get-Service NetSteer`가 `Running`이면 설치된 것입니다. 설정 프로그램은 시작 메뉴의 **NetSteer**로 엽니다.
5. 관리자 권한 없이 변경을 적용하려면 계정을 "NetSteer Operators" 그룹에 넣고 다시 로그인합니다(`net localgroup "NetSteer Operators" <계정> /add`, 또는 설치 값 `OPERATORS`).

설치 값을 주지 않으면 단독 모드로 설치됩니다. 망이 이상해지면 [복구 스크립트](#복구-스크립트)를 실행합니다.

### 서명 없는 설치 파일

회사 코드 서명 인증서가 없어 당분간 설치 파일은 서명 없이 배포합니다(2026-12-17 결정).

- 인터넷에서 받은 파일이라 실행할 때 SmartScreen 경고가 뜰 수 있습니다. 받은 파일이 맞는지 확인한 뒤 `Unblock-File`로 차단을 풉니다.
- 회사 보안 프로그램이 설치를 막으면 우회하지 말고 IT에 문의하세요.
- 여러 PC에 배포하기 전에는 인증서를 마련해 [서명](#설치-파일-만들기와-서명)하는 것을 권합니다. 앱별 출구 지정 드라이버(설계 2단계)에는 EV 코드 서명 인증서가 꼭 필요합니다.

## 설치 값

명령줄 속성으로 줍니다. 주지 않은 값은 "그대로 둠"입니다. 업그레이드나 재설치 때 값을 다시 주지 않아도 기존 설정과 등록 상태가 남습니다.

| 속성 | 뜻 |
| --- | --- |
| `MODE` | `standalone`(기본) 또는 `managed` |
| `GROUP` | 관리 모드 그룹. 정책 안의 그룹 ID와 같아야 적용됩니다 |
| `SERVER_URL` | 중앙 서버 주소(`https://...:8443`). https만 받습니다 |
| `SERVER_PIN` | 서버 확인 값(64자리 16진수, 서버 로그에 나옴). `SERVER_CA`와 둘 중 하나 |
| `SERVER_CA` | 서버 인증서를 발급한 사내 CA(PEM 파일 경로) |
| `ENROLL_TOKEN` | 서버 관리 화면에서 만든 등록 토큰. 설치 기록과 명령줄 기록에 남지 않습니다. 등록되면 서비스가 지웁니다 |
| `POLICY_URL` | 공유 정책 파일 주소(서버 없이 쓸 때) |
| `POLICY_KEYS` | 정책 서명 공개 키(`.pub`) 경로. 여러 개는 `;`로. 2개 이상을 권장합니다 |
| `PROTECTED_FILE` | 보호 목록에 더할 앱·도메인·대역(JSON 파일 경로) |
| `OPERATORS` | "NetSteer Operators"에 넣을 계정이나 그룹(`CORP\netsteer-ops`). 여러 개는 `;`로 |
| `TRAY_AUTOSTART` | 로그인할 때 트레이 시작. `1`(기본) 또는 `0`. 한 번 정하면 업그레이드 때도 유지 |
| `INSTALL_DRIVER` | 앱별 경로 드라이버. 아직 없어 설치 기록에 "아직 없음"만 남깁니다 |

파일 경로가 상대 경로면 MSI가 있는 폴더를 기준으로 합니다. 값이 틀리면 설치를 멈추고 이유를 보여 줍니다(설치 창, 또는 `/l*v` 설치 기록).

### 예: 서버로 관리

```
msiexec /i NetSteer-0.5.40.msi /qn /l*v netsteer-install.log ^
  MODE=managed GROUP=team-a SERVER_URL=https://netsteer.corp.example:8443 ^
  SERVER_PIN=3F9A...(64자리) ENROLL_TOKEN=<토큰> ^
  POLICY_KEYS="admin-1.pub;admin-2.pub" OPERATORS=CORP\netsteer-ops
```

### 예: 공유 폴더의 정책 파일로 관리

```
msiexec /i NetSteer-0.5.40.msi /qn MODE=managed GROUP=team-a ^
  POLICY_URL=\\fileserver\netsteer\team-a.policy.json POLICY_KEYS="admin-1.pub;admin-2.pub"
```

### 회사 관리 도구로 배포

- **Intune**: 앱 종류 "기간 업무(LOB) 앱"에 MSI를 올리고, 명령줄 인수에 위 속성을 넣습니다. 등록 토큰은 그룹마다 따로 만들고 유효 기간을 짧게 두세요.
- **그룹 정책(GPO)**: 소프트웨어 설치는 명령줄 속성을 받지 않습니다. 변환 파일(`.mst`)에 속성을 넣거나, 시작 스크립트에서 `msiexec`를 부르세요.
- **SCCM/Configuration Manager**: 배포 유형 명령줄에 그대로 넣습니다.

서명하지 않은 MSI는 SmartScreen 경고가 뜨고 회사 보안 프로그램이 막을 수 있습니다([서명 없는 설치 파일](#서명-없는-설치-파일)). 인증서가 생기면 회사 배포 전에 `tools/Sign-Release.ps1`로 서명하세요.

## 관리 모드: 정책 키와 서명본

정책은 관리자 PC의 TPM 안에 있는 키로 서명합니다. 개인 키는 PC 밖으로 나가지 않고, PC와 서버는 공개 키(`.pub`)로 확인만 합니다. 키를 잃으면 정책을 바꿀 수 없으니 관리자 두 명 이상이 각자 키를 만들어 두세요.

```
netsteer-policy keygen --name admin-1                     # admin-1.pub와 keyId를 내보냄
netsteer-policy sign --key admin-1 --in team-a.json --out team-a.policy.json --previous <이전 서명본>
netsteer-policy verify --in team-a.policy.json --pub admin-1.pub --group team-a
netsteer-policy sign-command --key admin-1 --kind reapply --group team-a --device <기기 id> --out cmd.json
```

- `sign`은 이전 서명본과의 차이를 보여 주고 `y`를 받아야 서명합니다. 버전은 이전보다 높아야 합니다.
- 원격 명령(`reapply`, `diagnose`, `reset`)은 기본 10분 동안만 유효합니다(`--minutes`, 최대 1440).
- 공개 키는 PC 설치 값 `POLICY_KEYS`로 넣고, 서버를 쓰면 관리 화면 "등록"의 "서명 키"에도 올립니다.
- 공유 폴더로 쓰면 서명본을 `POLICY_URL` 위치에 둡니다. 서버로 쓰면 관리 화면 "그룹과 정책"에서 정책을 고쳐 [배포 준비]를 누르고, 받은 파일에 서명해 다시 올립니다([서버 설치](server-install.md#정책-배포)).
- 정책 본문은 설정 프로그램의 정책 편집 모드로도 만들고 서명할 수 있습니다.

## 업그레이드

새 버전 MSI를 같은 방법으로 설치하면 이전 버전을 지우고 새로 설치합니다(설정과 등록 상태는 그대로). 낮은 버전으로는 내리지 못합니다.

## 제거

```
msiexec /x NetSteer-0.5.40.msi /qn
```

제거하면 먼저 NetSteer가 바꾼 것(경로, NRPT, 방화벽 규칙, 메트릭)을 기본값으로 되돌린 뒤, 프로그램 파일, `C:\ProgramData\NetSteer`, 장치 인증서, "NetSteer Operators" 그룹을 지웁니다. 다시 설치하면 새 PC로 등록됩니다(서버에서 이전 PC를 폐기하세요).

- 설정을 남기려면 `KEEP_SETTINGS=1`을 줍니다. `config.json`, 로컬 규칙, 보호 목록, 공개 키, 서버 CA가 남습니다.
- 되돌리기가 실패하면 제거는 계속되지만 `C:\ProgramData\NetSteer`는 남기고, 그 폴더에 복구 스크립트를 복사해 둡니다.

## 복구 스크립트

프로그램이 켜지지 않거나 네트워크가 이상할 때 관리자 PowerShell에서 실행합니다.

```
powershell -ExecutionPolicy Bypass -File "C:\Program Files\NetSteer\Reset-NetSteer.ps1" -WhatIf   # 무엇을 할지 보기만
powershell -ExecutionPolicy Bypass -File "C:\Program Files\NetSteer\Reset-NetSteer.ps1"
```

서비스를 멈추고 자동 시작을 끈 뒤, 서비스 실행 파일로 기록을 따라 되돌립니다. 실행 파일이 망가졌으면(또는 `-Fallback`을 주면) 기록 없이 할 수 있는 만큼 지웁니다: 이름표가 붙은 방화벽 규칙과 NRPT 규칙, 기록을 읽을 수 있으면 NetSteer가 넣은 경로와 메트릭, 그다음 DHCP 갱신. 끝에 서비스를 다시 켜는 명령을 보여 줍니다.

## 설치 파일 만들기와 서명

Windows에서 .NET SDK로 만듭니다(WiX 5는 NuGet으로 받습니다).

```
.\installer\build.ps1 -Version 0.5.40        # artifacts\msi\NetSteer-0.5.40.msi, NetSteer.Server-0.5.40.msi
```

CI(설치 파일 작업)도 같은 스크립트로 만들어 결과물(`netsteer-msi`)로 올립니다. 서명은 서명 인증서가 있는 PC에서 합니다(서명 키를 저장소와 빌드 시스템에 두지 않는다는 설계 결정).

```
.\tools\Sign-Release.ps1 -Thumbprint <인증서 지문> -PublishFolder artifacts\publish\pc, artifacts\publish\server
.\installer\build.ps1 -Version 0.5.40 -SkipPublish
.\tools\Sign-Release.ps1 -Thumbprint <인증서 지문> -Msi artifacts\msi\NetSteer-0.5.40.msi, artifacts\msi\NetSteer.Server-0.5.40.msi
```
