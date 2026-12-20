# NetSteer

Windows PC 한 대에 붙은 여러 네트워크(유선 사내망, Wi-Fi, USB 테더링, 장비망, VPN)를 이름 붙여 관리하고, 목적지 IP 대역과 도메인마다 어느 네트워크로 나갈지 정하는 프로그램입니다. 규칙에 없는 나머지 통신은 대표망으로 나갑니다. 바꾸기 전에 미리 보여 주고, 바꾼 뒤 점검해서 문제가 있으면 이전 상태로 되돌립니다.

- **단독 모드**: PC 한 대에서 설정 프로그램으로 직접 씁니다.
- **관리 모드**: 관리자가 서명한 정책을 공유 폴더나 중앙 서버로 여러 PC에 내려보내고, 서버의 웹 화면에서 PC 상태를 모아 봅니다.

설계 전체는 [docs/design.md](docs/design.md)에 있습니다.

## 지금 상태 (2026-12-18)

설계의 1단계를 다섯 단계로 나눠 모두 `main`에 넣었습니다. 단계별 계획과 구현하며 달라진 점은 [docs/implementation-plan.md](docs/implementation-plan.md)에 있습니다.

| 들어간 것 | 내용 |
| --- | --- |
| 기반 | 설정 모델, 네트워크 판별, 적용 계획과 차이 계산, 정책 층 합치기, 금지 규칙, 정책·원격 명령 서명 확인 |
| PC 서비스 | 감지 → 계획 → 적용 → 점검 → 확정 또는 복원. 경로, 인터페이스 메트릭, DNS 규칙(NRPT), 앱 차단(방화벽) |
| 설정 프로그램 | 화면과 트레이, 미리보기와 30초 확인 창, 정책 편집, 서비스 없이 한 번 적용하는 수동 모드 |
| 정책 서명 도구 | `netsteer-policy`: TPM 안의 키로 정책과 원격 명령에 서명 |
| 중앙 서버 | PC 등록과 상태 수집, 정책·명령 배포(상호 TLS), 관리 웹 화면(계정 + 휴대폰 인증 앱) |
| 설치 파일 | PC용·서버용 MSI(런타임 포함), 복구 스크립트, 서명 스크립트 |

아직 남은 것:

- **실제 PC 시험**: 경로·메트릭·NRPT·방화벽 변경, 설정 프로그램 실행, TPM 서명, MSI 설치는 GitHub Actions의 Windows에서 빌드와 자동 시험까지만 했습니다. 회사 PC에서 망 전환, 회사 VPN과 함께 쓰기, 재부팅 뒤 상태를 확인해야 합니다.
- **앱별 출구 지정**: 프로그램마다 나갈 네트워크를 정하는 WFP 드라이버는 EV 코드 서명 인증서가 필요해 만들지 않기로 했습니다(2026-12-20). 지금은 목적지 IP 대역과 도메인으로만 나누고, 앱은 차단만 됩니다.

2단계로 만드는 것(계획 [docs/phase-2-plan.md](docs/phase-2-plan.md)):

- **지정 대역만 쓰는 망**: 망 설정의 "지정 대역만 쓰기"를 켜면 그 망은 대역 규칙이 보낸 대역만 쓰고, 나머지 통신은 대표망 순서의 다른 망으로 나갑니다. 다른 망이 모두 끊기면 그 망이 마지막 출구가 되고 경고가 뜹니다.
- **NetSteer 기준 어댑터 순서**: Windows 10부터 어댑터 목록 순서도 인터페이스 메트릭을 따릅니다. NetSteer는 대표망 → 대표망 순서의 나머지 → 순서 밖 망 → 어떤 망에도 맞지 않는 어댑터 순으로 메트릭을 정해, "첫 번째 어댑터"나 "메트릭 1순위"를 고르는 앱이 대표망의 IP를 쓰게 합니다. VPN 어댑터는 건드리지 않습니다. 적용 뒤 실제 목록 순서가 다르면 경고합니다.
- **코드 서명**: 회사 코드 서명 인증서가 없어 당분간 설치 파일은 서명 없이 배포합니다. 설치할 때 Windows 경고가 뜨고 회사 보안 프로그램이 막을 수 있습니다.

## 설치 (PC 한 대, 단독 모드)

1. GitHub 저장소의 **Actions** 탭에서 `main`의 최신 성공(초록색) 실행을 엽니다.
2. 아래쪽 **Artifacts**에서 `netsteer-msi`를 받아 압축을 풀고, PC용 `NetSteer-<버전>.msi`를 씁니다(`NetSteer.Server-<버전>.msi`는 서버용입니다).
3. 관리자 PowerShell에서 그 폴더로 가서 설치합니다.

   ```
   Unblock-File .\NetSteer-<버전>.msi
   msiexec /i NetSteer-<버전>.msi /l*v netsteer-install.log
   ```

4. `Get-Service NetSteer`가 `Running`이면 설치된 것입니다. 설정 프로그램은 시작 메뉴의 **NetSteer**로 엽니다.
5. 관리자 권한 없이 변경을 적용하려면 계정을 로컬 그룹 **NetSteer Operators**에 넣고 다시 로그인합니다.

망이 이상해지면 관리자 PowerShell에서 `C:\Program Files\NetSteer\Reset-NetSteer.ps1`을 실행합니다. 회사 보안 프로그램이 설치를 막으면 우회하지 말고 IT에 문의하세요.

관리 모드 설치 값, 회사 배포 도구(Intune·GPO·SCCM), 업그레이드와 제거는 [docs/pc-install.md](docs/pc-install.md)에, 중앙 서버는 [docs/server-install.md](docs/server-install.md)에 있습니다.

## 문서

| 문서 | 내용 |
| --- | --- |
| [docs/design.md](docs/design.md) | 설계(원리, 구성, 보안 설계, 1·2단계 범위) |
| [docs/implementation-plan.md](docs/implementation-plan.md) | 구현 단계별 계획, 테스트 범위, 결정과 달라진 점 |
| [docs/pc-install.md](docs/pc-install.md) | PC 설치·업그레이드·제거, 정책 키와 서명, 복구, 설치 파일 만들기 |
| [docs/server-install.md](docs/server-install.md) | 중앙 서버 설치(Docker, Windows MSI)와 처음 시작 |

## 저장소 구성

| 경로 | 내용 |
| --- | --- |
| `src/NetSteer.Contracts` | PC와 서버가 주고받는 메시지, 정책·원격 명령 서명 형식과 확인 |
| `src/NetSteer.Core` | Windows에 의존하지 않는 판단 부분(설정 모델, IP 대역, 적용 계획과 차이, 금지 규칙) |
| `src/NetSteer.Platform` | Windows 연결(경로·메트릭, NRPT, 방화벽, 변경 알림, TPM 서명 키, 기기 식별) |
| `src/NetSteer.Service` | SYSTEM 서비스, 서버 연결(에이전트), 설치·초기화·제거 명령 |
| `src/NetSteer.App.Core`, `src/NetSteer.App` | 설정 프로그램(화면 밖 로직과 WPF 화면) |
| `src/NetSteer.PolicyTool` | 정책 서명 도구 `netsteer-policy` |
| `src/NetSteer.Server` | 중앙 서버와 관리 웹 화면 |
| `tests/` | `NetSteer.Tests`(Core·서비스·설정 프로그램), `NetSteer.Server.Tests` |
| `installer/` | WiX 5 MSI 원본, `build.ps1`, 설치 시험 `Test-Installer.ps1` |
| `tools/` | 복구 스크립트 `Reset-NetSteer.ps1`, 서명 스크립트 `Sign-Release.ps1` |
| `Dockerfile` | 서버 컨테이너 이미지 |

## 빌드와 테스트

.NET 10 SDK(`global.json`의 버전)가 필요합니다.

```
dotnet build NetSteer.slnx
dotnet test NetSteer.slnx
```

Linux에서도 전체가 빌드됩니다. Windows가 있어야 하는 시험은 Linux에서 건너뜁니다.

설치 파일은 Windows에서 `.\installer\build.ps1 -Version <버전>`으로 만듭니다(`artifacts\msi`에 생김).

CI(GitHub Actions)는 `main`과 PR마다 네 작업을 돌립니다: Core 테스트(Linux), 전체 빌드와 테스트(Windows), 설치 파일 빌드와 무인 설치·제거 시험(Windows), 서버 컨테이너 이미지(Linux). 설치 파일 버전은 `0.5.<실행 번호>`입니다.
