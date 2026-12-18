# NetSteer 서버 설치

서버는 관리 모드 PC를 등록하고, 서명된 정책과 원격 명령을 내려보내고, PC 상태를 모아 웹 화면으로 보여 줍니다. PC 한 대만 쓰는 단독 모드에는 서버가 필요 없습니다.

서버는 두 가지로 돌릴 수 있습니다. 어느 쪽이든 서버는 서명하지 않습니다. 정책과 명령은 관리자 PC(TPM 키)에서 서명해 올립니다.

| 포트 | 용도 | 누가 접속 |
| --- | --- | --- |
| 8443 | PC 에이전트 API(상호 TLS) | 관리하는 모든 PC |
| 9443 | 관리 화면 | `AdminSite.AllowedRanges`에 넣은 대역(비우면 서버 자신만) |

데이터 폴더에는 SQLite 데이터베이스, 서버 TLS 인증서와 키, 장치 인증서 CA 키, Data Protection 키가 있습니다. 이 폴더를 백업하고, 서버 관리자만 읽을 수 있게 두세요.

## 처음 시작

1. 서버를 시작하면 로그(콘솔)에 두 가지가 나옵니다.
   - **일회용 설치 코드**: 관리자 계정이 하나도 없을 때만 나옵니다.
   - **서버 확인 값**(자체 서명 인증서의 공개 키 SHA-256): PC 설치(MSI)에 넣습니다. 회사 인증서(PFX)를 쓰려면 `Certificate`와 `CertificatePassword` 설정에 넣습니다.
2. 관리 화면 `https://<서버>:9443/setup`에서 설치 코드, 아이디, 비밀번호(12자 이상)를 넣고, 휴대폰 인증 앱으로 QR 코드를 찍어 첫 관리자를 만듭니다. 복구 코드는 이때 한 번만 보입니다.
3. 관리자 계정이 생기면 첫 설정 화면은 닫힙니다.

## 정책 배포

관리 화면의 메뉴는 대시보드, PC, 그룹과 정책, 등록, 감사 기록, 사용자입니다. 처음 쓸 때는 이 순서로 합니다.

1. **그룹과 정책**에서 그룹을 만듭니다. 그룹 ID는 PC 설치 값 `GROUP`과 같아야 합니다.
2. **등록**의 "서명 키"에 관리자 PC에서 만든 공개 키(`netsteer-policy keygen`, [PC 설치](pc-install.md#관리-모드-정책-키와-서명본))를 올립니다. 서버는 서명을 확인만 하고 개인 키는 받지 않습니다.
3. **등록**에서 그룹별 등록 토큰을 만들어 PC 설치 값 `ENROLL_TOKEN`으로 씁니다. 토큰은 만들 때 한 번만 보입니다. "서버 확인 값"도 이 화면에 있습니다.
4. 그룹 화면에서 정책을 고치고 [배포 준비]를 누른 뒤, 준비한 파일(`<그룹>-v<버전>.json`)을 받아 관리자 PC에서 화면에 나온 명령으로 서명합니다.
5. 서명본(`<그룹>-v<버전>.signed.json`)을 그룹 화면에 올리고 인증 앱 코드를 넣어 배포합니다. 서버는 서명 키, 버전, 준비한 파일과 같은지 확인합니다.

원격 명령(다시 적용, 환경 진단, 기본값 복원)은 **PC** 화면에서 같은 방식으로 서명본을 올립니다. 관리 화면에서 한 일은 **감사 기록**에서 볼 수 있습니다.

## Linux 컨테이너(Docker)

```
docker build -t netsteer-server .
docker run -d --name netsteer --restart unless-stopped \
  -p 8443:8443 -p 9443:9443 \
  -v netsteer-data:/data \
  -e NetSteer__ServerNames__0=netsteer.corp.example \
  -e NetSteer__AdminSite__AllowedRanges__0=10.1.0.0/24 \
  netsteer-server
docker logs netsteer   # 설치 코드와 서버 확인 값
```

- 컨테이너 안에서는 요청이 Docker 네트워크 주소로 들어오므로, 관리 화면을 쓰려면 `AllowedRanges`에 관리자 PC 대역을 넣어야 합니다(포트를 그대로 내보내면 Docker 게이트웨이 주소로 보일 수 있습니다. 이 경우 그 주소도 넣으세요).
- `ServerNames`는 PC가 접속할 이름입니다. 자체 서명 인증서에 들어갑니다.
- Linux에는 Windows DPAPI가 없어 Data Protection 키가 볼륨에 암호화 없이 저장됩니다(로그에 경고가 나옵니다). 볼륨 접근을 서버 관리자로 제한하세요.

## Windows 서버(MSI)

`NetSteer.Server-<버전>.msi`를 관리자 권한으로 설치합니다. .NET 런타임이 들어 있습니다. 서비스 `NetSteer.Server`(자동 시작, SYSTEM)를 등록하고, 설치 값으로 `appsettings.Production.json`을 쓰고, 방화벽 규칙을 만든 뒤 서비스를 시작합니다.

```
msiexec /i NetSteer.Server-0.5.40.msi /qn /l*v netsteer-server.log ^
  SERVER_NAMES=netsteer.corp.example ADMIN_RANGES=10.1.0.0/24
```

| 속성 | 뜻 |
| --- | --- |
| `DATA_DIR` | 데이터 폴더(전체 경로). 기본 `C:\ProgramData\NetSteer\Server` |
| `SERVER_NAMES` | PC가 접속할 이름. 여러 개는 `;`로. 자체 서명 인증서에 들어갑니다 |
| `ADMIN_RANGES` | 관리 화면에 들어올 대역(`10.1.0.0/24`). 여러 개는 `;`로. 비우면 서버 자신에서만 |
| `CERT_FILE`, `CERT_PASSWORD` | 회사 인증서(PFX)를 쓸 때. 데이터 폴더에 복사합니다. 비밀번호는 설치 기록에 남지 않습니다 |

- 주지 않은 값은 그대로 둡니다(업그레이드 때 다시 줄 필요 없음).
- 방화벽: PC 연결 포트(8443)는 어디서나, 관리 화면 포트(9443)는 `ADMIN_RANGES`에서만 열고, 규칙은 서버 실행 파일에만 적용합니다. `ADMIN_RANGES`가 없으면 관리 화면 규칙을 만들지 않습니다. 포트를 설정 파일에서 바꿨다면 다음 설치·업그레이드 때 그 포트로 맞춥니다.
- `appsettings.Production.json`과 데이터 폴더는 SYSTEM과 Administrators만 읽습니다(인증서 비밀번호가 들어 있음).
- 제거하면 서비스, 프로그램 파일, 방화벽 규칙을 지웁니다. 데이터 폴더와 `appsettings.Production.json`은 남깁니다(다시 설치하면 이어서 씁니다). 완전히 지우려면 제거 뒤 두 곳을 직접 지우세요.

서비스로 돌 때 설치 코드와 서버 확인 값은 Windows 이벤트 로그(응용 프로그램, 원본 NetSteer.Server)에 남습니다. Windows에서는 Data Protection 키를 DPAPI(컴퓨터 단위)로 암호화합니다.

### MSI 없이 등록하기

```
dotnet publish src/NetSteer.Server/NetSteer.Server.csproj -c Release -r win-x64 --self-contained false -o C:\NetSteer\Server
New-Service -Name NetSteer.Server -BinaryPathName "C:\NetSteer\Server\NetSteer.Server.exe" -DisplayName "NetSteer Server" -StartupType Automatic
```

설정은 `appsettings.json`의 `NetSteer` 절(`DataDirectory`, `ServerNames`, `AdminSite.AllowedRanges`)에 넣고, 방화벽 규칙은 직접 만듭니다.
