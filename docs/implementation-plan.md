# NetSteer 1단계 구현 계획

기준: `docs/design.md` (커밋 4c59762, 보안 설계 포함). 설계와 다르게 가야 할 곳은 바꾸기 전에 확인을 받는다.

**현재 상태(2026-12-18)**: 다섯 단계 모두 `main`에 병합했다(PR #1~#5, 2026-12-17). CI 네 작업(Core 테스트, Windows 전체 빌드와 테스트, 설치 파일, 서버 컨테이너)이 모두 통과한다. 남은 것은 다음과 같다.

- 실제 Windows PC 시험: 단계마다 "이 환경에서 확인할 수 없는 것"에 적은 항목(경로·메트릭·NRPT·방화벽 변경, WPF 실행, TPM 서명, 회사 PC에서의 MSI 설치, VPN과 함께 쓰기, 재부팅 뒤 상태).
- 앱별 출구 지정(WFP 드라이버): 설계 2단계라 이 계획에 넣지 않았다. 서명 인증서가 없어 드라이버는 빼고, 2단계(지정 대역 망과 PC 전체 어댑터 순서)를 `docs/phase-2-plan.md`에 따로 둔다.
- 코드 서명: 회사 코드 서명 인증서가 없어 당분간 설치 파일은 서명 없이 배포한다(2026-12-17 결정). 인증서가 생기면 `tools/Sign-Release.ps1`로 서명한다.

## 구현 단계

설계의 1단계(대역·도메인 규칙, 앱 차단, 단독·관리 모드, 중앙 서버와 웹 화면)를 다섯 단계로 나눈다. 단계마다 브랜치 하나와 PR 하나를 만들고, 병합은 확인을 받은 뒤에 한다. 2단계의 WFP 드라이버(`NetSteer.Driver`)는 이 계획에 넣지 않는다.

| 단계 | 내용 | 프로젝트 | 이 환경(Linux)에서 확인할 수 있는 것 |
| --- | --- | --- | --- |
| 1. 기반(Core) | 솔루션 구조, 설정 모델과 JSON, CIDR, 네트워크 판별, 계획·diff, 정책 층 합치기, 금지 규칙, 정책·명령 서명 형식과 검증, CI | `NetSteer.Core`, `NetSteer.Contracts`, `NetSteer.Tests` | 빌드와 단위 테스트 전부 |
| 2. PC 서비스 | 감지 → 계획 → 적용 → 점검 → 복원, 저널과 스냅샷, 이름 있는 파이프(호출자 확인), 환경 진단, VPN 감지, 정책 받기(공유 파일) | `NetSteer.Platform`, `NetSteer.Service` | 흐름은 가짜 Platform으로 테스트. IP Helper·NRPT·방화벽 호출은 컴파일만 |
| 3. 설정 프로그램과 서명 도구 | WPF 7개 화면과 트레이, 미리보기와 30초 확인 창, 정책 편집 모드, 수동 적용 모드, `netsteer-policy sign/verify`(TPM 키) | `NetSteer.App`, `NetSteer.PolicyTool` | 컴파일과 화면 밖 로직 테스트. 화면 실행과 TPM 서명은 확인 불가 |
| 4. 중앙 서버 | 에이전트 API(등록, 상태, 정책, 명령, 상호 TLS), EF Core + SQLite, 계정 + TOTP, Blazor 웹 화면 7개, 감사 기록, 에이전트 쪽 서버 연결 | `NetSteer.Server`, `NetSteer.Service`(에이전트) | 빌드, API 통합 테스트, 컨테이너 이미지 빌드 |
| 5. 설치와 마무리 | WiX MSI(무인 설치 옵션, 토큰 숨김, 드라이버 선택 항목 자리), 복구 스크립트, Windows 서비스 설치본, Windows CI 빌드 | `installer/`, `tools/` | 파일 작성만. MSI 빌드와 설치 시험은 Windows에서 |

Windows에서만 확인할 수 있는 것(실제 경로·메트릭·NRPT·방화벽 변경, WPF 실행, TPM, MSI)은 단계 보고에 따로 적는다. CI는 GitHub Actions로 Linux(Core·Server 테스트)와 Windows(전체 빌드) 두 작업을 둔다.

## 1단계(기반) 계획 문서

### 1. 기능 개요

Windows API에 의존하지 않는 두뇌 부분을 만든다. 입력은 설정(또는 정책 층 + 로컬 층)과 "지금 PC 상태" 스냅샷이고, 출력은 "있어야 할 상태"와 지금 상태와의 차이(적용 순서대로 정렬), 규칙별 상태, 경고다. 정책과 원격 명령의 서명 형식과 검증도 여기서 만든다. 서비스, 설정 프로그램, 서버가 모두 이 코드를 같이 쓴다.

### 2. 인터페이스 설계

`NetSteer.Core`

```csharp
// 주소
public readonly record struct IpPrefix(IPAddress Network, int Length)
{
    public static bool TryParse(string text, out IpPrefix prefix);   // "10.0.0.0/8", "fd12:3456::/48", 호스트 비트가 켜져 있으면 false
    public AddressFamily Family { get; }
    public bool IsDefault { get; }                                    // 0.0.0.0/0, ::/0
    public bool Contains(IPAddress address);
    public bool Contains(IpPrefix other);
    public bool Overlaps(IpPrefix other);
}

// 설정 모델 (설계의 JSON 예시와 같은 이름, camelCase)
public sealed record NetSteerConfig(IReadOnlyList<NetworkProfile> Networks, IReadOnlyList<Rule> Rules,
    PrimarySettings Primary, Options Options, ManagementSettings? Management);
public sealed record NetworkProfile(string Id, string Name, NetworkKind Kind, bool ReadOnly, NetworkMatch Match, IReadOnlyList<IPAddress> Dns);
public sealed record NetworkMatch(string? AdapterId, string? AdapterMac, string? AdapterDescription,   // 설명은 * 패턴
    IReadOnlyList<IpPrefix> IpRange, IPAddress? Gateway, string? GatewayMac, string? Ssid, string? DnsSuffix, MatchTrust Trust);
public enum NetworkKind { Wired, Wifi, Tethering, Equipment, Vpn }
public enum MatchTrust { None, DomainAuthenticated, GatewayMac }
public sealed record Rule(string Name, RuleType Type, IReadOnlyList<string> Targets, RuleAction Action, string Use,
    string? Fallback, WhenDown WhenDown, IReadOnlyList<IpPrefix> Except, bool Enabled, bool AllowOutsideVpn,
    DomainRouteSettings? DomainRoutes, string? Probe);
public enum RuleType { Destination, App }
public enum RuleAction { Route, Deny }
public enum WhenDown { Primary, Block }
public sealed record DomainRouteSettings(bool Enabled, IReadOnlyList<IpPrefix> AllowedRanges, int MaxRoutes = 32);
public sealed record PrimarySettings(IReadOnlyList<string> Order, string OtherDefaults, string OnFailure, string Probe, int Failures);
public sealed record Options(bool Ipv6, int ConfirmSeconds, bool AutoRollback, bool BlockInternetWhenPrimaryDown);

public static class ConfigSerializer { NetSteerConfig Parse(string json); string Serialize(NetSteerConfig config); }
public static class ConfigValidator { IReadOnlyList<Issue> Validate(NetSteerConfig config); }   // 없는 망 id, 중복 id, 잘못된 CIDR, 앱 규칙의 "보냄"(드라이버 필요) 등

// 지금 PC 상태 (Platform이 채움)
public sealed record HostSnapshot(IReadOnlyList<AdapterState> Adapters, VpnState Vpn, bool FirewallLocalRulesApply,
    bool DriverAvailable, IReadOnlyDictionary<string, IReadOnlyList<IPAddress>> ResolvedDomains,
    IReadOnlyList<OwnedItem> CurrentOwned);          // 저널에 기록된, NetSteer가 만든 항목의 현재 값
public sealed record AdapterState(Guid Id, ulong Luid, string Description, string Mac, AdapterKind Kind, bool IsUp,
    IReadOnlyList<IpPrefix> Addresses, IReadOnlyList<IPAddress> Gateways, string? GatewayMac,
    IReadOnlyList<IPAddress> DnsServers, string? DnsSuffix, string? Ssid, NlaCategory Category,
    int Ipv4Metric, int Ipv6Metric, bool AutomaticMetric);
public sealed record VpnState(bool Connected, bool FullTunnel, bool AlwaysOn, bool BlocksOutside, IReadOnlyList<IPAddress> ServerAddresses);

// 계산
public static class NetworkMatcher { IReadOnlyList<AdapterMatch> Match(NetSteerConfig c, HostSnapshot h); }  // AdapterMatch(AdapterId, NetworkId?, Strong)
public static class Planner { Plan Compute(NetSteerConfig c, HostSnapshot h, ProtectedList p); }
public sealed record Plan(DesiredState Desired, IReadOnlyList<RuleStatus> Rules, string? PrimaryNetworkId,
    IReadOnlyList<Issue> Warnings, IReadOnlyList<Issue> Refusals);   // Refusals가 있으면 적용하지 않음
public sealed record DesiredState(IReadOnlyList<MetricItem> Metrics, IReadOnlyList<RouteItem> Routes,
    IReadOnlyList<NrptItem> Nrpt, IReadOnlyList<FirewallItem> Firewall);
public enum RuleState { Applied, UsingFallback, Blocked, Conflict, PausedForVpn, NotPossibleByPolicy, Disabled, NetworkDown }
public static class Differ { ChangeSet Diff(DesiredState desired, IReadOnlyList<OwnedItem> current); }  // 순서: 경로 추가 → 메트릭 → 경로 삭제 → NRPT → 방화벽
public static class Guardrails { IReadOnlyList<Issue> Check(DesiredState d, HostSnapshot h, ProtectedList p); }  // 금지 규칙
public static class LayerMerger { MergeResult Merge(PolicyDocument policy, LocalLayer local); }   // 정책 우선, 같은 대상 로컬 규칙 무시 + 경고, 잠금 반영
```

`NetSteer.Contracts`

```csharp
public sealed record SignedEnvelope(string KeyId, string Alg, string Payload, string Signature);  // Alg = "ES256", Payload = base64(UTF-8 JSON), 아래 열린 질문 1
public sealed record PolicyDocument(string Group, long Version, PolicyLocks Locks, NetSteerConfig Settings,
    IReadOnlyList<string> ProtectedAdditions, IReadOnlyList<string> RevokedKeyIds);
public sealed record RemoteCommand(Guid Id, CommandKind Kind, string Group, IReadOnlyList<string> DeviceIds,
    DateTimeOffset IssuedAt, DateTimeOffset ExpiresAt);
public enum CommandKind { Reapply, Diagnose, ResetToDefaults }
public static class SignatureVerifier
{
    VerifyResult<PolicyDocument> VerifyPolicy(SignedEnvelope e, TrustedKeys keys, string myGroup, long currentVersion);
    VerifyResult<RemoteCommand> VerifyCommand(SignedEnvelope e, TrustedKeys keys, string myGroup, string myDeviceId, DateTimeOffset now);
}
// 상태 보고·체크인 메시지 형식(StatusReport, CheckInResponse)은 형식만 정하고, 쓰임은 4단계에서 채운다
```

### 3. 테스트 범위

정상 동작

- [MUST] 설계 문서의 예시 JSON을 읽고 다시 써도 같은 내용이 된다
- [MUST] 대표망 순서에서 연결된 것 중 가장 위가 대표망이 되고, 그 어댑터 메트릭이 IPv4·IPv6 모두 가장 낮게, 다른 망은 높게 계획된다
- [MUST] 대역 규칙이 사용할 네트워크의 어댑터와 게이트웨이로 IPv4·IPv6 경로를 만든다
- [MUST] 1순위가 끊기면 대체 네트워크로, 둘 다 없으면 `whenDown`에 따라 대표망 사용 또는 방화벽 "막음"이 된다
- [MUST] 도메인 규칙이 NRPT 항목을 만들고, 켜면 허용 대역 안의 해석 IP만 /32(/128) 경로로 만든다
- [MUST] 앱 "사용 금지" 규칙이 방화벽 차단 항목을 만든다
- [MUST] Differ가 지금 상태와 다른 것만 내고, 정해진 순서로 정렬한다
- [MUST] 정책 층과 로컬 층을 합칠 때 정책이 이기고 같은 대상의 로컬 규칙은 경고와 함께 빠진다. `allowLocalRules=false`면 로컬 규칙이 모두 빠진다
- [MUST] 올바른 키로 서명한 정책은 그룹이 같고 버전이 높을 때 통과한다

입력

- [MUST] 호스트 비트가 켜진 CIDR, 범위 밖 길이, 빈 문자열을 거부한다
- [MUST] 없는 네트워크 id를 가리키는 규칙, 중복 id를 검증 오류로 낸다
- [MUST] 드라이버가 없을 때 앱 "보냄" 규칙은 적용하지 않고 상태로 알린다
- [OPTIONAL] 어댑터 설명 패턴의 `*`가 대소문자 구분 없이 동작한다

식별·권한(보안 설계)

- [MUST] 사내 트래픽을 받는 망은 Wi-Fi 이름과 대역만 맞으면 "약한 식별"이고 사내 규칙의 출구가 되지 않는다. NLA 도메인 인증이나 게이트웨이 MAC이 맞으면 일치한다
- [MUST] 금지 규칙: "." NRPT, 보호 대상(백신·VPN·Windows 업데이트) 차단, VPN 어댑터의 경로·메트릭·DNS 변경을 거부한다
- [MUST] 도메인 경로는 VPN 서버, DNS 서버, 대표망 게이트웨이 주소를 빼고, 규칙당 상한을 넘지 않는다
- [MUST] 서명이 틀리거나, 모르는 키, 폐기된 키, 다른 그룹, 같거나 낮은 버전의 정책은 거부한다
- [MUST] 원격 명령은 만료가 지났거나 이 PC가 대상이 아니면 거부한다

상태

- [MUST] 전체 터널이나 항상 켜진 VPN이 연결된 동안 VPN 밖으로 보내는 규칙은 `PausedForVpn`이 되고, `allowOutsideVpn`인 규칙만 남는다
- [MUST] "VPN 외 통신 차단"이 켜져 있으면 해당 규칙은 `NotPossibleByPolicy`가 된다
- [MUST] 방화벽 로컬 규칙이 적용되지 않는 PC에서는 차단 항목을 만들지 않고 알린다
- [MUST] 계획 결과 IPv4나 IPv6 기본 경로가 0개가 되면 적용을 거부한다
- [MUST] VPN 어댑터는 대표망 순서에 있어도 메트릭을 바꾸지 않는다("VPN이 관리 중")
- [OPTIONAL] 앱 규칙과 대역 규칙이 겹치면 충돌로 표시하고 예외 대역이 있으면 충돌이 아니다

경계값

- [MUST] /0, /32, /128 대역의 포함 판정
- [MUST] 도메인 경로 상한 32개 정확히, 33번째는 버리고 경고
- [MUST] 명령 만료 시각과 정확히 같은 시각은 거부(만료로 본다)
- [OPTIONAL] 메트릭 값 범위(1~9999) 밖 계산 방지

### 4. 열린 질문과 결정

세 가지 모두 2026년 12월 16일에 추천대로 정했다. 설계 문서의 서명 예시도 봉투 형식으로 고쳤다.

1. **서명 방식(결정: 봉투 형식)**: 설계의 예시는 정책 JSON 안에 `"signature"` 칸을 둔다. 이 방식은 서명할 때와 확인할 때 JSON을 글자 하나까지 똑같이 만드는 규칙(정규화)이 필요하고, 여기서 틀리면 맞는 서명도 거부되거나 반대로 다른 내용이 통과할 수 있다. 그래서 정책 본문을 바이트 그대로 base64로 감싸고 그 바이트에 서명하는 봉투 형식(`keyId`, `alg`, `payload`, `signature`)을 추천한다. 서명 대상(그룹 ID, 버전, 본문)과 키·알고리즘(TPM의 ECDSA P-256)은 설계 그대로다.
2. **보호 대상 목록의 형식(결정: 추천대로)**: 설계는 "설치 때 MSI로 넣고 정책으로는 늘리기만"이라고만 정한다. 앱 실행 파일 경로, 도메인, IP 대역 세 종류를 받는 목록으로 만들고, Windows 업데이트와 Microsoft Defender는 기본으로 넣는다.
3. **CI(결정: 추천대로)**: GitHub Actions로 PR마다 Linux 테스트와 Windows 빌드를 돌린다(공개 저장소라 비용 없음).

## 2단계(PC 서비스) 계획 문서

### 1. 기능 개요

1단계의 두뇌(계획·차이·금지 규칙·서명 검증)를 실제 PC에서 돌리는 SYSTEM 서비스를 만든다. 서비스는 Windows의 변경 알림을 2초 묶어 받고, 감지 → 계획 → 비교 → 스냅샷 → 적용 → 점검 → 확정 또는 복원을 돈다. 설정 프로그램과는 이름 있는 파이프로 이야기하고, 관리 모드면 공유 정책 파일(B 방식)을 받아 서명을 확인한다. 서버 연결(에이전트)은 4단계에서 붙인다.

Windows를 직접 부르는 부분은 `NetSteer.Platform`에 모으고 인터페이스 뒤에 둔다. 흐름 전체는 가짜 Platform으로 Linux에서 테스트하고, 실제 호출은 GitHub Actions의 Windows 작업에서 위험 없는 시험 항목(문서용 주소 대역, `NetSteer:CI` 이름)으로 확인한다. 모든 프로젝트는 `net10.0`으로 두고 Windows 전용 코드에 `[SupportedOSPlatform("windows")]`를 붙인다. 그래서 흐름 코드는 Linux에서 빌드·테스트되고, 서비스 실행 파일은 Windows에서만 돈다.

### 2. 인터페이스 설계

`NetSteer.Platform` (Windows 구현과 인터페이스)

```csharp
public interface IHostReader { HostSnapshot ReadHost(); }                 // 어댑터, NLA 분류, VPN 상태, 방화벽 로컬 규칙 병합 여부
public interface IRouteStore                                              // IP Helper: CreateIpForwardEntry2 / DeleteIpForwardEntry2 / GetIpForwardTable2
{
    IReadOnlyList<RouteEntry> List();
    void Add(RouteEntry route); void Remove(RouteEntry route);
}
public interface IMetricStore                                             // GetIpInterfaceEntry / SetIpInterfaceEntry (UseAutomaticMetric 포함)
{
    InterfaceMetric Get(Guid adapterId, AddressFamily family);
    void Set(Guid adapterId, AddressFamily family, int metric); void RestoreAutomatic(Guid adapterId, AddressFamily family);
}
public interface INrptStore { IReadOnlyList<NrptItem> ListOwned(); void Upsert(NrptItem item); void Remove(string ns); bool GroupPolicyNrptPresent(); }
public interface IFirewallStore { IReadOnlyList<FirewallItem> ListOwned(); void Upsert(FirewallItem item); void Remove(string name); bool LocalRulesApply(); }
public interface IChangeNotifier { event EventHandler Changed; }          // NotifyRouteChange2 / NotifyIpInterfaceChange / NotifyUnicastIpAddressChange
public interface IProbe { Task<bool> TryConnectAsync(Uri target, TimeSpan timeout, CancellationToken ct); }
public interface IDomainResolver { Task<IReadOnlyList<IPAddress>> ResolveAsync(string domain, CancellationToken ct); }
public interface IRemoteSessions { IReadOnlyList<IPAddress> ActiveRemotePeers(); }   // 지금 연결된 RDP(3389)·SSH(22) 상대 주소
public interface IDhcp { void Renew(Guid adapterId); }
```

`NetSteer.Service` (흐름. Windows 의존 없음, 호스트 연결만 Windows 전용)

```csharp
public sealed class Journal                        // C:\ProgramData\NetSteer\journal\journal.json, 임시 파일에 쓰고 바꿔 끼움
{
    JournalState State { get; }                    // Idle, Applying, AwaitingConfirm, Committed, RolledBack
    IReadOnlyList<SnapshotEntry> Snapshot { get; } // 바꾸기 전 값(자동 메트릭 여부 포함)
    IReadOnlyList<RouteEntry> OwnedRoutes { get; } // 프로그램이 넣은 경로 (대역, 다음 홉, 어댑터, 메트릭)
}
public sealed class Engine
{
    Task<CycleResult> RunCycleAsync(CycleTrigger trigger, CancellationToken ct);   // Automatic | User(applyId)
    void Confirm(Guid applyId);                                                    // 30초 확인 창의 [유지]
    Task RevertAsync(); Task PauseAsync(); Task ResumeAsync(); Task ResetToDefaultsAsync();
    EngineStatus Status { get; }                                                   // 대표망, 규칙별 상태, 경고, 마지막 결과
}
public sealed class Debouncer(TimeSpan window, TimeProvider time);                // 알림 2초 묶음, 자기 적용 중 알림 무시
public sealed class PolicyFetcher                                                  // 공유 폴더 또는 HTTPS에서 봉투를 받아 SignatureVerifier로 확인
{
    Task<PolicyFetchResult> FetchAsync(CancellationToken ct);                      // 실패하면 마지막 정책 유지
}
public sealed class Diagnostics { IReadOnlyList<DiagnosticResult> Run(); }         // Contracts의 DiagnosticResult 사용
public static class PipeProtocol                                                   // 4바이트 길이 + UTF-8 JSON, 한 메시지 최대 1MB
public sealed class PipeDispatcher                                                 // 요청 종류별 권한 확인 후 Engine 호출
{
    PipeResponse Handle(PipeRequest request, CallerIdentity caller);
}
public sealed record CallerIdentity(string User, bool IsElevatedAdmin, bool IsOperator);
```

파이프 요청: 상태 읽기, 설정 읽기, 미리보기, 적용(확인 창 포함), 유지, 되돌리기, 일시 중지·재개, 기본값 복원, 환경 진단, 경로 테스트(이 주소는 어디로 나가나). 앞의 둘과 미리보기·진단·경로 테스트는 로그인한 사용자 누구나, 나머지는 바꾸는 요청이라 권한이 있어야 한다.

### 3. 테스트 범위

흐름(가짜 Platform, Linux)

- [MUST] 바뀔 것이 없으면 아무것도 쓰지 않는다
- [MUST] 첫 변경 전에 스냅샷이 저널에 저장되고, 변경은 1단계 Differ 순서대로 Platform에 간다
- [MUST] 변경 하나가 실패하면 그때까지 바꾼 것을 거꾸로 되돌리고, 저널은 RolledBack, 이유가 상태에 남는다
- [MUST] 점검(규칙 확인 대상, 대표망 인터넷 확인)이 실패하면 복원하고, 통과하면 Committed가 된다
- [MUST] 사용자 적용은 확인 창 시간 안에 [유지]가 오면 확정, 시간이 지나면 복원한다
- [MUST] 금지 규칙에 걸린 계획은 하나도 적용하지 않고 거부 이유를 남긴다
- [MUST] 2초 안에 온 알림 여러 개는 계획 한 번으로 묶이고, 자기 적용 중 생긴 알림으로 다시 돌지 않는다
- [MUST] 서비스가 적용 도중 죽어 저널이 Applying이면, 다시 시작할 때 스냅샷으로 복원부터 한다
- [MUST] 프로그램이 넣은 경로가 남에 의해 3회 연속 지워지면 그 규칙을 멈추고 알린다. 2회까지는 다시 넣는다
- [MUST] 기본값 복원과 되돌리기는 저널 기록과 지금 상태가 같은 경로, "NetSteer:" 이름의 NRPT·방화벽 항목만 지우고, 메트릭은 스냅샷 값(자동 여부 포함)으로 돌린다. VPN이 만든 같은 대역 경로는 남는다
- [MUST] 일시 중지 중에는 알림이 와도 적용하지 않고, 재개하면 설정대로 다시 적용한다
- [MUST] 자동 재적용은 지금 연결된 원격 접속(RDP·SSH) 상대 주소를 포함하는 경로 변경을 건너뛰고 경고한다(열린 질문 2)
- [MUST] 도메인 경로용 이름 풀이 결과가 계획에 들어가고, 풀이가 실패하면 /32 경로 없이 NRPT만 적용한다
- [MUST] 방화벽 로컬 규칙이 병합되지 않거나 그룹 정책 NRPT가 있으면 진단에 나오고, 해당 규칙이 "회사 정책으로 불가"가 된다

정책 받기

- [MUST] 그룹이 같고 버전이 높은 서명 정책을 받으면 저장하고 정책 층으로 쓴다
- [MUST] 받기 실패, 서명 오류, 같거나 낮은 버전이면 마지막 정책을 그대로 쓰고 이유를 알린다
- [MUST] 정책의 폐기 키 목록은 저장되고 줄어들지 않는다

파이프

- [MUST] 바꾸는 요청은 상승된 관리자 토큰이나 "NetSteer 운영자" 그룹만 통과하고, 거부는 기록한다(열린 질문 1)
- [MUST] 길이 머리 + JSON 메시지가 실제 파이프로 오가고, 1MB를 넘는 메시지는 끊는다
- [OPTIONAL] 잘못된 JSON이 와도 서비스가 죽지 않고 오류 응답을 준다

Windows CI(실제 API, `windows-latest`에서만 실행)

- [MUST] 어댑터와 경로 표를 읽고 기본 경로가 있는 어댑터를 찾는다
- [MUST] 문서용 대역(198.51.100.0/24) 경로를 넣고, 목록에서 찾고, 지운다
- [MUST] `NetSteer:CI` 방화벽 차단 규칙(없는 프로그램 경로)을 넣고, 읽고, 지운다
- [MUST] `.netsteer-ci.invalid` NRPT 규칙을 넣고, 읽고, 지운다
- [OPTIONAL] 어댑터 메트릭을 지금 값 그대로 다시 써 보고 자동 메트릭 여부를 읽는다

### 4. 열린 질문

1. **"Administrators"의 뜻(설계 보완)**: 설계는 설정 변경을 "Administrators와 NetSteer 운영자 그룹"에 허용한다. Windows는 관리자 계정도 평소에는 권한을 뺀 토큰으로 프로그램을 돌리므로, 이 토큰을 관리자로 쳐 주면 그 사용자로 도는 악성코드도 서비스를 통해 설정을 바꿀 수 있다(보안 설계의 첫 번째 위험). 그래서 관리자는 "관리자 권한으로 실행"한 경우만 인정하고, 평소에 쓰려면 운영자 그룹에 넣는 것을 추천한다. 설치할 때 설치한 사용자를 운영자 그룹에 넣는 선택 항목은 5단계 MSI에 둔다.
2. **원격 접속 보호와 자동 재적용(설계 보완)**: 설계는 원격 접속이 쓰는 경로를 바꾸면 "미리보기에서 빨간색, 확인 창 복원 강제"라고 정한다. 사람이 없는 자동 재적용에서는 확인할 사람이 없어 30초 뒤 되돌리기가 반복된다. 그래서 자동 재적용은 그 변경만 건너뛰고 경고하며, 사람이 직접 적용할 때만 확인 창과 함께 바꾸는 것을 추천한다.
3. **NRPT 저장 위치(설계 범위 안의 선택)**: 그룹 정책 위치가 아니라 로컬 NRPT(WMI `MSFT_DnsClientNrptRule`, `Add-DnsClientNrptRule`과 같은 곳)에 쓴다. 그룹 정책 NRPT가 있으면 Windows가 로컬 NRPT를 쓰지 않으므로, 이때는 진단에서 알리고 도메인 규칙을 "회사 정책으로 불가"로 둔다. 이 동작은 Windows CI에서 확인한다.

### 5. 이 환경에서 확인할 수 없는 것

- 서비스를 SYSTEM으로 설치해 돌리는 것, 실제 망 변경 알림, 회사 VPN과의 공존, 실제 사용자 계정으로 파이프 권한 확인, 이벤트 로그 기록은 실제 Windows PC에서 확인해야 한다.
- `CreateIpForwardEntry2`로 넣은 경로가 재부팅 뒤 남지 않는지(설계의 "활성 저장소에만")는 Windows에서 재부팅해 확인해야 한다. 남는다면 경로를 넣을 때 저장소를 지정하는 다른 호출로 바꾼다.

## 3단계(설정 프로그램과 서명 도구) 계획 문서

### 1. 기능 개요

일반 권한으로 도는 설정 프로그램(WPF 7개 화면과 트레이)과 관리자 PC에서 정책·원격 명령에 서명하는 명령줄 도구를 만든다. 설정 프로그램은 모든 변경을 파이프로 서비스에 맡기고, "미리보기 후 적용"과 30초 확인 창을 거친다. 서비스 없이 관리자로 실행해 한 번만 적용하는 수동 적용 모드와, 같은 화면으로 정책 본문을 고쳐 TPM 키로 서명하는 정책 편집 모드도 넣는다.

화면 뒤의 판단(입력 검사, 충돌 경고, 확인 창 시간 세기, 트레이 알림을 띄울지, 정책 버전 올리기)은 `NetSteer.App.Core`(net10.0)에 두어 Linux에서 테스트한다. `NetSteer.App`(net10.0-windows, WPF)은 화면과 연결만 맡는다. WPF 프로젝트는 Linux에서도 빌드되므로(XAML 컴파일 포함) CI 두 작업 모두에서 빌드하고, 화면 실행만 Windows에서 확인한다.

서비스 쪽에는 화면이 필요로 하는 파이프 요청(저장 후 적용, 설정 이력, 대표망 임시 전환, 실제 경로 조회)과 대표망 장애 감시를 더한다.

### 2. 인터페이스 설계

`NetSteer.Service` (더하는 것)

```csharp
// 파이프 요청 추가
PreviewSettings      // 저장 전 설정으로 미리보기. 누구나. 아무것도 쓰지 않음
ApplySettings        // 설정 저장 + 적용(확인 창). 권한 필요. 확인 시간이 지나거나 점검 실패면 설정 파일도 이전 것으로 되돌림(열린 질문 1)
ListHistory          // 저장한 설정 이력(최근 20개: 시각, 사용자, 요약). 누구나
ReadHistory          // 이력 하나의 설정 본문. 화면이 이것을 미리보기 → ApplySettings 하면 "이 시점으로 되돌리기"
SwitchPrimary        // 대표망을 순서상 다음으로 임시 전환. 권한 필요(열린 질문 2)
ClearPrimaryOverride // 원래 순서로. 권한 필요

public sealed record PipeRequest(PipeRequestKind Kind)
{
    public NetSteerConfig? Settings { get; init; }   // PreviewSettings, ApplySettings
    public LocalLayer? Local { get; init; }          // 관리 모드에서는 로컬 층만 저장 가능(allowLocalRules일 때)
    public string? HistoryId { get; init; }
}
public sealed record PipeStatus(...)                  // 더하는 칸: PrimaryOverride, PrimaryHealth(연속 실패 수, 장애 여부), Adapters(현황 카드용), Policy(그룹, 버전, 받은 시각, 결과)
public sealed record RouteTestResult(string? NetworkId, string? Rule, Guid? AdapterId)
{
    public BestRoute? Actual { get; init; }           // Windows가 고른 실제 경로: 출구 어댑터, 다음 홉, 최종 메트릭(GetBestRoute2)
    public IReadOnlyList<IPAddress> Resolved { get; init; } = [];   // 도메인 입력이면 풀이 결과
    public bool? Connected { get; init; }             // [연결 테스트]를 누른 경우 TCP 연결 결과
}
public sealed class SettingsStore                     // config.json / local.json 저장, 이력 폴더 history\, 임시 파일 쓰고 바꿔 끼움
public sealed class PrimaryHealth(IProbe probe, TimeProvider time)   // 30초마다 대표망 확인 주소, failures회 연속 실패면 장애
```

`NetSteer.Platform` (더하는 것)

```csharp
public interface IBestRoute { BestRoute? Find(IPAddress destination); }   // GetBestRoute2
public interface ISigningKeyStore                                          // Windows: CNG "Microsoft Platform Crypto Provider"(TPM), 사용자 범위, 내보내기 불가
{
    SigningKeyInfo Create(string name);       // 이미 있으면 거부
    SigningKeyInfo? Find(string name);        // KeyId(SPKI SHA-256), 공개 키 SPKI
    byte[] Sign(string name, byte[] data);    // ES256, r||s 64바이트
}
```

`NetSteer.Contracts` (더하는 것)

```csharp
public static class EnvelopeSigner          // 본문 → 봉투. 서명은 ISigningKeyStore 또는 테스트용 ECDsa
{
    SignedEnvelope SignPolicy(PolicyDocument policy, Func<byte[], byte[]> sign, string keyId);
    SignedEnvelope SignCommand(RemoteCommand command, Func<byte[], byte[]> sign, string keyId);
}
public static class PolicyComparer { IReadOnlyList<string> Describe(PolicyDocument? previous, PolicyDocument next); }  // 서명 전에 보여줄 변경 요약
```

`NetSteer.App.Core` (net10.0, 화면 뒤 판단)

```csharp
public interface INetSteerClient            // 파이프 클라이언트(NamedPipeClientStream). 테스트는 가짜
public sealed class DashboardViewModel      // 어댑터 카드, 대표망, 규칙별 상태, 정책 그룹·버전
public sealed class NetworksViewModel       // 목록, 편집, "지금 붙어 있는 어댑터로 만들기", 일치 여부
public sealed class RulesViewModel          // 대역/도메인/앱 탭, CIDR 검사, 겹치는 대역·앱과 대역 충돌 경고, 자물쇠(정책 항목)
public sealed class PrimaryViewModel        // 순서 바꾸기, 확인 주소, 실패 횟수
public sealed class RouteTestViewModel
public sealed class PreviewViewModel        // 변경 목록(원격 접속에 걸리는 변경 빨간색), 적용·취소, 이력과 이 시점으로 되돌리기, 기본값 복원
public sealed class DiagnosticsViewModel
public sealed class ConfirmCountdown(TimeProvider time)   // 30초 확인 창: 남은 시간, [유지], 시간이 지나면 닫힘
public sealed class TrayState               // 3초마다 상태를 읽고, 바뀐 것만 알림(대표망 장애, 자동 복원, 새 경고)
public sealed class PolicyEditSession       // 정책 본문 열기(봉투면 payload를 풀어 읽음), 고치기, 버전 +1, 이전 서명본과 차이 요약
public sealed class ManualApplyHost         // 수동 적용 모드: 같은 Engine을 프로세스 안에서 한 번 돌림, 앱 규칙 제외(열린 질문 3)
```

`NetSteer.App` (net10.0-windows, WPF): 화면 7개, 트레이(알림 영역 아이콘), 확인 창, 정책 편집 창. 바인딩만 하고 판단은 App.Core에 맡긴다.

`NetSteer.PolicyTool` (`netsteer-policy`)

```
netsteer-policy keygen  --name <키 이름>                         TPM 안에 키를 만들고 공개 키(.pub)와 keyId를 내보냄
netsteer-policy sign    --key <이름> --in <정책 본문.json> [--previous <이전 서명본>] --out <파일>
                        변경 요약을 보여주고 y를 받아야 서명(--yes로 생략)
netsteer-policy sign-command --key <이름> --kind reapply|diagnose|reset --group <그룹> [--device <id>...] [--minutes 10]
netsteer-policy verify  --in <서명본> --pub <키.pub>... [--group <그룹>]
```

TPM이 없거나 Platform Crypto Provider를 쓸 수 없으면 서명을 거부하고 이유를 알린다. 소프트웨어 키로 대신하는 옵션은 두지 않는다(설계의 "키를 밖으로 꺼낼 수 없다").

### 3. 테스트 범위

서비스 추가분(가짜 Platform, Linux)

- [MUST] 저장 전 설정으로 미리보기하면 차이와 거부 이유가 나오고, 파일과 Platform에는 아무것도 쓰지 않는다
- [MUST] ApplySettings 후 [유지]가 오면 새 설정이 config.json과 이력에 남고, 시간이 지나거나 점검이 실패하면 config.json이 이전 내용으로 돌아간다
- [MUST] 잘못된 설정(검증 오류, 금지 규칙)은 저장하지 않고 이유를 돌려준다
- [MUST] 관리 모드에서는 로컬 층만 저장되고, `allowLocalRules=false`이거나 정책 규칙을 고치려 하면 거부한다
- [MUST] 이력은 최근 20개까지 남고, 이력 하나를 읽어 그대로 적용할 수 있다
- [MUST] 대표망 확인이 `failures`회 연속 실패하면 상태에 장애로 나오고, 한 번 성공하면 풀린다. NetSteer는 스스로 대표망을 바꾸지 않는다
- [MUST] SwitchPrimary는 순서상 다음 연결된 망을 대표망으로 계획하고, ClearPrimaryOverride 전까지 유지한다. 권한 없는 호출자는 거부한다
- [MUST] 경로 테스트가 실제 경로(가짜 IBestRoute), 도메인 풀이, 연결 결과를 함께 돌려준다

화면 뒤 판단(App.Core, 가짜 클라이언트)

- [MUST] 규칙 화면이 호스트 비트가 켜진 CIDR을 거부하고, 겹치는 대역과 앱·대역 충돌을 경고한다
- [MUST] 정책에서 온 규칙과 네트워크는 고칠 수 없고 자물쇠로 표시된다
- [MUST] "지금 붙어 있는 어댑터로 만들기"가 대역, 게이트웨이, SSID를 채우고, Wi-Fi 이름만 있는 망은 약한 식별로 표시한다
- [MUST] 미리보기에서 원격 접속에 걸리는 변경을 따로 표시한다
- [MUST] 확인 창은 서비스가 준 마감 시각까지 남은 시간을 세고, [유지]를 누르면 Keep을 보내며, 마감이 지나면 닫히고 복원됐다고 알린다
- [MUST] 트레이는 상태가 바뀐 때만 알린다(같은 경고를 3초마다 다시 띄우지 않음). 대표망 장애 알림에 [다음 순위로 전환]이 있다
- [MUST] 서비스가 없거나 파이프 연결이 안 되면 화면이 멈추지 않고 "서비스에 연결할 수 없음"을 보여준다
- [MUST] 정책 편집에서 저장하면 버전이 이전 서명본보다 1 높고, 그룹과 잠금이 본문에 들어간다
- [MUST] 수동 적용 모드는 앱 규칙을 빼고 적용하며 확인 창을 거친다. 서비스가 돌고 있으면 시작하지 않는다

서명 도구(Linux, 테스트용 키)

- [MUST] sign으로 만든 봉투를 verify와 1단계 SignatureVerifier가 통과시킨다
- [MUST] sign은 이전 서명본보다 버전이 높지 않으면 거부하고, 변경 요약을 보여준 뒤 확인을 받는다
- [MUST] sign-command가 만든 명령은 만료 시각(기본 10분)이 있고, 정책 서명으로 바꿔 쓸 수 없다(`type`이 다름)
- [MUST] verify는 틀린 키, 바뀐 payload, 다른 그룹을 거부한다

Windows CI(`windows-latest`)

- [MUST] App, PolicyTool을 포함한 전체 빌드
- [MUST] 실제 파이프로 ApplySettings → Keep이 오가고, 시험용 설정 폴더에 저장된다
- [OPTIONAL] 각 화면(XAML)을 STA 스레드에서 열어 바인딩 오류 없이 뜨는지 확인
- [OPTIONAL] TPM이 있으면 키를 만들어 서명하고 지운다. 없으면 건너뛰고 이유를 남긴다

### 4. 열린 질문

1. **확인 창 복원 때 설정 파일도 되돌림(설계 보완)**: 설계는 확인 시간이 지나면 "스냅샷으로 되돌린다"고 정하지만 설정 파일은 말하지 않는다. 파일을 새 설정으로 둔 채 망만 되돌리면 다음 자동 재적용(망 변경, 15분 주기)이 같은 설정을 다시 적용해 버린다. 그래서 [유지]를 받기 전까지 새 설정을 확정하지 않고, 복원하면 설정 파일도 이전 것으로 돌리는 것을 추천한다.
2. **[다음 순위로 전환]은 임시 전환(설계 보완)**: 저장된 대표망 순서는 그대로 두고, 사용자가 [원래 순서로]를 누를 때까지 다음 순위 망을 대표망으로 쓴다. 원래 대표망이 살아나도 스스로 돌아가지 않는다(설계의 "NetSteer는 대표망을 스스로 바꾸지 않는다"). 서비스가 다시 시작되면 임시 전환은 풀린다.
3. **수동 적용 모드와 서비스(설계 보완)**: 수동 적용 모드는 NetSteer 서비스가 돌고 있으면 시작하지 않는다. 둘이 같은 경로와 메트릭을 두고 다투는 것을 막기 위해서다. 수동 적용의 저널은 `C:\ProgramData\NetSteer\manual\`에 따로 둔다.

그 밖에 정한 값: 설정 이력 20개, 트레이 상태 읽기 3초, 대표망 확인 30초 간격. 프로젝트는 설계의 `NetSteer.App`을 `App.Core`(판단)와 `App`(화면)으로 나눈다.

### 5. 이 환경에서 확인할 수 없는 것

- 화면을 실제로 띄워 보는 것(배치, 글꼴, 고해상도 화면, 트레이 알림)과 일반 사용자 계정에서의 동작은 Windows PC에서 확인해야 한다.
- TPM 키 만들기와 서명은 TPM이 있는 PC에서만 확인된다. GitHub의 Windows 실행기에 TPM이 없으면 CI에서도 확인하지 못한다. TPM 키에 PIN을 걸지 여부와 그 화면도 실제 PC에서 본다.
- 수동 적용 모드는 관리자 권한과 실제 망 변경이 필요해 Windows PC에서 확인해야 한다.

## 4단계(중앙 관리 서버와 웹 화면) 계획 문서

### 1. 기능 개요

관리 모드 PC들의 상태를 모으고, 그룹 정책과 원격 명령을 나눠 주는 서버(`NetSteer.Server`)와, PC 서비스 안에서 그 서버에 접속하는 에이전트를 만든다. 서버는 서명하지 않는다. 정책과 명령은 3단계의 `netsteer-policy`(관리자 PC의 TPM 키)로 서명해 올리고, 서버는 서명을 확인한 뒤 PC에 그대로 전달한다. PC는 1단계의 `SignatureVerifier`로 다시 확인한다.

서버는 ASP.NET Core(.NET 10) 프로그램 하나에 두 개의 포트를 연다.

- 에이전트 API 포트: 상호 TLS. 등록 요청만 장치 인증서 없이 받고, 나머지는 장치 인증서가 있어야 한다.
- 관리 화면 포트: Blazor 웹 화면. 관리자 대역에서만 받고, 계정 + TOTP로 로그인한다.

에이전트(`NetSteer.Service` 안)는 1분마다 상태를 보내고, 응답으로 새 정책과 대기 중인 명령을 받는다. 받은 정책은 2단계의 정책 적용 순서(서명·그룹·버전 확인 → 스냅샷 → 적용 → 점검 → 실패 시 복원)를 그대로 거치고, 명령은 서명·대상·기한·재사용 여부를 확인한 뒤 실행한다. 서버에 닿지 못하면 마지막 정책으로 계속 동작한다.

단계 안의 작업은 3단계처럼 PR 하나에 커밋을 나눠 올린다: (가) 데이터와 에이전트 API, (나) PC 쪽 에이전트, (다) 로그인과 감사 기록, (라) 웹 화면, (마) 컨테이너와 Windows 서비스 설치본.

### 2. 인터페이스 설계

새 프로젝트

| 프로젝트 | 대상 | 내용 |
| --- | --- | --- |
| `NetSteer.Server` | net10.0, ASP.NET Core | 에이전트 API, Blazor 웹 화면, EF Core + SQLite, Identity + TOTP, 감사 기록, 정리 작업 |
| `NetSteer.Server.Tests` | net10.0 | API 통합 테스트(`WebApplicationFactory`, 메모리 안 SQLite), 화면 뒤 판단 테스트 |

새로 쓰는 패키지(모두 Microsoft 공식 또는 널리 쓰는 것): `Microsoft.AspNetCore.Identity.EntityFrameworkCore`, `Microsoft.EntityFrameworkCore.Sqlite`, `Microsoft.EntityFrameworkCore.Design`(마이그레이션 생성용), `Microsoft.Extensions.Hosting.WindowsServices`, 테스트용 `Microsoft.AspNetCore.Mvc.Testing`, `bunit`(Blazor 화면 시험).

데이터(EF Core, SQLite 파일 하나)

```csharp
Group            (Id, Name, Description)
Device           (Id: Guid, GroupId, Name, State: Pending|Approved|Revoked, EnrolledAt, ApprovedBy, LastSeenAt,
                  CertificateSerial, CertificateExpiresAt, PublicKeySpki, Pilot: bool)
DeviceStatus     (DeviceId, ReceivedAt, Report: StatusReport JSON)      // 바뀐 보고만 새 줄로. 90일 뒤 삭제
EnrollmentToken  (Id, GroupId, Hash, ExpiresAt, UsesLeft, CreatedBy, RevokedAt)   // 토큰 원문은 저장하지 않음
SigningKey       (KeyId, Name, PublicKeySpki, AddedBy, RevokedAt)        // 관리자 PC의 정책 서명 공개 키(최소 2개)
PolicyDraft      (GroupId, Version, Body: PolicyDocument JSON, PreparedBy, PreparedAt)   // [배포 준비]가 만든 서명할 내용
PolicyRelease    (GroupId, Version, Envelope JSON, KeyId, Stage: Pilot|All, DeployedBy, DeployedAt)
PendingCommand   (CommandId, Envelope JSON, ExpiresAt, CreatedBy)  + PendingCommandTarget(CommandId, DeviceId, DeliveredAt, Result)
AuditEntry       (Id, At, User, Action, Target, Detail)            // 정책 변경, 배포, 명령, 로그인, 사용자·토큰·키 관리
Identity 표       (사용자, 역할 Admin|Viewer, TOTP 비밀은 Data Protection으로 암호화, 복구 코드는 해시)
```

에이전트 API(`/agent/v1`, JSON은 `AgentJson` 규칙)

```
POST /agent/v1/enroll           장치 인증서 없이. { token, deviceName, csr }  → { deviceId, state: Pending }
                                 CSR은 PC가 만든 키로 서명돼 있어 키를 가진 쪽만 낼 수 있다. 토큰 사용 횟수를 줄인다
POST /agent/v1/enroll/status    장치 인증서 없이. { deviceId, nonce, signature(같은 키로 nonce 서명) }
                                 → Pending | Approved + 장치 인증서(PEM, 1년) | Rejected
POST /agent/v1/checkin          상호 TLS. StatusReport → CheckInResponse(새 정책 봉투, 명령 봉투들, NextCheckInSeconds=60)
POST /agent/v1/renew            상호 TLS. 만료 30일 전부터. 새 CSR → 새 인증서. 이전 인증서는 새 것이 처음 쓰일 때 폐기
```

모든 상호 TLS 요청은 인증서의 장치 id와 일련번호를 데이터베이스와 맞춰 보고, 폐기됐거나 승인 전이면 401을 돌려준다(설계의 "접속할 때마다 폐기 여부 확인"). 서버는 체크인 응답에 새 정책을 넣을 때 그 PC의 정책 버전보다 높은 배포본만 넣는다.

서버 쪽 핵심 클래스

```csharp
public sealed class DeviceCertificateAuthority   // 장치 인증서 발급·갱신. 열린 질문 3
public sealed class EnrollmentService            // 토큰 확인(해시 비교, 기한, 횟수), 대기 PC 만들기, 승인·거절·폐기
public sealed class CheckInService               // 상태 저장(바뀐 것만), 내려줄 정책·명령 고르기, 명령 결과 기록
public sealed class PolicyReleaseService         // 배포 준비 → 서명본 올리기 확인 → 시범 배포 → 전체 배포. 열린 질문 1
public sealed class CommandService               // 서명된 명령 올리기 확인(키, 그룹, 대상 PC가 그 그룹인지, 기한) → 대기열
public sealed class StepUpVerifier               // 중요한 작업 직전 TOTP 다시 받기. 열린 질문 4
public sealed class AuditLog
public sealed class RetentionJob                 // 하루 한 번 90일 지난 상태 기록 삭제
public sealed class AdminNetworkFilter           // 관리 화면 포트에서 관리자 대역 밖 요청 거부
```

서버가 올라온 서명본을 받는 조건

- 정책: 등록된 서명 키이고 폐기되지 않았다. 봉투의 본문이 [배포 준비] 때 만든 내용과 바이트 단위로 같다(그룹, 버전, 본문). 그 그룹의 마지막 배포 버전보다 높다.
- 명령: 등록된 서명 키, 그룹과 대상 PC가 실제로 그 그룹의 승인된 PC, 기한이 남았고 24시간 이하, 같은 명령 id가 처음.
- 웹 화면은 서명할 내용과 함께 그대로 실행할 `netsteer-policy sign ...` / `sign-command ...` 명령줄을 보여준다. 서명 키 폐기는 웹에서 하고, 남은 키로 서명한 "키 교체" 정책(`RevokedKeyIds`)을 바로 배포 준비한다.

설정(`appsettings.json`)

```json
{
  "NetSteer": {
    "Database": "data/netsteer.db",
    "AgentApi":   { "Port": 8443, "Certificate": "server.pfx" },
    "AdminSite":  { "Port": 9443, "Certificate": "server.pfx", "AllowedRanges": [] },
    "CheckInSeconds": 60,
    "StatusRetentionDays": 90,
    "IdleLogoutMinutes": 30
  }
}
```

`AllowedRanges`가 비어 있으면 관리 화면은 서버 자신(localhost)에서만 열린다. 서버 TLS 인증서를 주지 않으면 처음 시작할 때 자체 서명 인증서를 만들고 그 공개 키 지문을 로그와 화면에 보여준다. MSI에는 이 지문(또는 사내 CA)을 넣는다.

웹 화면(Blazor, 대화형 서버 렌더링)

| 화면 | 이번 단계 구현 |
| --- | --- |
| 대시보드 | 전체 PC, 최근 5분 안 접속, 오류·충돌 PC, 진행 중 배포 |
| PC 목록 | 그룹, 마지막 접속, 정책 버전, 대표망, 적용 결과, 드라이버 상태로 거르기와 정렬 |
| PC 상세 | 어댑터 종류와 일치한 망, 규칙 상태, 적용 이력, 진단, 명령 3가지(명령 준비 → 서명본 올리기) |
| 그룹과 정책 | 3단계 `RuleEditor`·`NetworkEditor`의 검사를 그대로 써서 편집, `PolicyComparer` 미리보기, 배포 준비, 서명본 올리기, 시범 → 전체 배포 |
| 등록 | 토큰 만들기(원문은 한 번만 보여줌)와 폐기, 대기 PC 승인·거절, PC 폐기, 서명 키 등록·폐기 |
| 감사 기록 | 기간·사용자·종류로 거르기 |
| 사용자 | 관리자·보기 전용 계정 만들기, 잠금 해제, 비활성화 |

웹 보호: 쿠키 HttpOnly·Secure·SameSite=Strict, 위조 방지 토큰, 30분 유휴 로그아웃, 5회 실패 시 15분 잠금, 보기 전용 역할은 쓰는 작업 버튼이 없고 서버에서도 거부.

PC 쪽 에이전트(`NetSteer.Service`, 더하는 것)

```csharp
public interface IDeviceIdentity                 // NetSteer.Platform. Windows: 로컬 컴퓨터 인증서 저장소, 내보내기 불가 키(CNG)
{
    DeviceKey CreateKey();                       // 키 쌍 만들기, CSR 만들기
    void StoreCertificate(X509Certificate2 cert);
    X509Certificate2? Current { get; }
}
public sealed class ServerConnection             // HttpClient + 클라이언트 인증서, 서버 확인(지문 고정 또는 사내 CA)
public sealed class EnrollmentClient             // 토큰으로 등록 요청 → 승인될 때까지 1분마다 상태 확인 → 인증서 저장
public sealed class AgentLoop                    // 1분마다: StatusReport 만들기(Wi-Fi 이름·IP 없음) → checkin → 정책은 PolicyFetcher 경로로,
                                                 // 명령은 CommandRunner로. 실패하면 마지막 정책 유지, 다음 번에 밀린 결과 보냄
public sealed class CommandRunner                // VerifyCommand + 이 PC가 대상인지 + 이미 실행한 id인지(executed-commands.json, 30일 보관)
                                                 // Reapply → Engine 다시 적용, Diagnose → 환경 진단, ResetToDefaults → 기본값 복원
public sealed class CertificateRenewer           // 만료 30일 전부터 갱신
```

서버 설정(`ServiceSettings`에 더함): 서버 주소, 서버 확인 값(공개 키 지문 또는 사내 CA 인증서), 등록 토큰(처음 등록 뒤 지움). 설치는 5단계 MSI가 채우고, 이번 단계는 설정 파일에서 읽는다.

배포 형태: `Dockerfile`(Linux 컨테이너, 데이터 폴더를 볼륨으로)과 Windows 서비스(`UseWindowsService`) 둘 다. Windows 서비스 설치본(MSI)은 5단계.

### 3. 테스트 범위

등록과 인증(통합 테스트, 메모리 안 SQLite, 테스트용 인증서)

- [MUST] 유효한 토큰으로 등록하면 대기 PC가 생기고 토큰 사용 횟수가 준다. 기한 지난 토큰, 횟수 다 쓴 토큰, 폐기된 토큰은 거부한다
- [MUST] 토큰 원문은 데이터베이스와 로그 어디에도 남지 않는다(해시만)
- [MUST] 승인 전에는 등록 상태 확인이 Pending이고, 같은 키로 서명한 nonce가 아니면 상태를 알려주지 않는다
- [MUST] 승인하면 장치 id가 들어간 1년짜리 인증서가 나오고, 그 인증서로 체크인할 수 있다
- [MUST] 폐기한 PC의 인증서, 다른 CA의 인증서, 인증서 없는 요청은 체크인에서 401
- [MUST] 갱신하면 새 인증서가 나오고, 새 인증서가 처음 쓰인 뒤 이전 인증서는 거부된다

체크인

- [MUST] 상태 보고가 저장되고, 같은 내용이면 새 줄을 만들지 않는다. 마지막 접속 시각은 매번 바뀐다
- [MUST] 서버는 보고에 원래 Wi-Fi 이름이나 IP가 없음을 전제로 저장하고, 상태 기록은 90일이 지나면 정리 작업이 지운다
- [MUST] PC의 정책 버전보다 높은 배포본이 있으면 응답에 들어가고, 같으면 들어가지 않는다
- [MUST] 시범 배포 중에는 시범 PC만 새 정책을 받는다
- [MUST] 대기 명령은 대상 PC에만, 한 번만 내려가고, 기한이 지나면 내려가지 않는다. 다음 체크인의 결과가 명령 이력에 남는다

정책과 명령 올리기

- [MUST] [배포 준비]가 그룹·버전(마지막+1)·본문을 만들고, 그 내용을 등록된 키로 서명한 봉투만 받는다
- [MUST] 본문이 준비한 내용과 다르거나, 등록되지 않았거나 폐기된 키이거나, 버전이 낮으면 거부한다
- [MUST] 서명 키를 폐기하면 그 키로 서명한 새 봉투를 받지 않고, "키 교체" 정책이 배포 준비된다
- [MUST] 명령은 대상 PC가 그 그룹의 승인된 PC가 아니거나, 기한이 지났거나, 24시간을 넘거나, 같은 id가 이미 있으면 거부한다
- [MUST] 서버 코드 어디에도 정책·명령 서명 함수가 없다(서버 어셈블리가 서명용 개인 키를 받는 API를 쓰지 않음을 확인하는 테스트)

로그인과 웹 보호

- [MUST] 비밀번호 + TOTP로만 로그인되고, 5회 틀리면 잠긴다. 복구 코드는 한 번만 쓸 수 있다
- [MUST] 첫 관리자 설정 화면은 계정이 생긴 뒤 다시 열리지 않는다(열린 질문 2)
- [MUST] 배포, 여러 PC 명령, 토큰 만들기, 사용자 관리, 서명 키 관리는 TOTP를 다시 받아야 하고, 이미 쓴 코드는 다시 받지 않는다
- [MUST] 보기 전용 계정의 쓰는 요청은 서버에서 거부한다
- [MUST] 관리 화면 포트는 허용 대역 밖 요청을 거부하고, 에이전트 API 포트는 관리 화면을 내주지 않는다
- [MUST] 쿠키 속성(HttpOnly, Secure, SameSite=Strict)과 위조 방지 토큰이 붙고, 30분 유휴 뒤 로그아웃된다
- [MUST] 정책 변경, 배포, 명령, 로그인 성공·실패, 사용자·토큰·키 관리가 감사 기록에 남는다

PC 쪽 에이전트(가짜 서버와 가짜 IDeviceIdentity, Linux)

- [MUST] 토큰으로 등록하고 승인될 때까지 기다린 뒤 인증서를 저장한다. 서버 지문이 다르면 접속하지 않는다
- [MUST] 1분마다 체크인하고, 보내는 보고에 Wi-Fi 이름과 IP 주소가 없다
- [MUST] 받은 정책은 2단계 정책 경로(서명, 그룹, 버전, 적용과 복원)를 거치고 결과를 다음 보고에 넣는다
- [MUST] 명령은 서명, 대상, 기한, 재사용을 확인한 뒤에만 실행하고, 데이터베이스에 직접 넣은 듯한 서명 없는 명령은 거부한다
- [MUST] 서버에 닿지 못하면 마지막 정책을 유지하고, 다시 닿으면 밀린 명령 결과를 보낸다
- [MUST] 만료 30일 전부터 인증서를 갱신한다
- [MUST] 서버 → 에이전트 끝까지: 실제 Kestrel(상호 TLS, 테스트 인증서)에 실제 에이전트가 등록 → 승인 → 체크인 → 정책 받기까지 오간다

웹 화면(bUnit, 화면 뒤 판단)

- [MUST] PC 목록 거르기와 정렬, 대시보드 숫자
- [MUST] 정책 편집이 3단계와 같은 입력 검사를 쓰고, 미리보기가 `PolicyComparer` 요약을 보여준다
- [MUST] 토큰 원문은 만든 직후 한 번만 보인다
- [OPTIONAL] 각 페이지가 오류 없이 그려지는지(bUnit 렌더 시험)

빌드와 배포

- [MUST] Linux·Windows CI에서 서버와 서버 테스트 빌드
- [OPTIONAL] Linux CI에서 `docker build`로 컨테이너 이미지가 만들어지는지

### 4. 열린 질문과 결정

2026년 12월 17일 GB님 답: 네 가지 모두 추천대로 한다.

1. **시범 배포는 같은 그룹 안의 시범 PC로(설계 보완)**: 설계는 "시험 그룹에 먼저 배포한 뒤 전체 배포"라고 하지만, 서명된 정책 안에 그룹 ID가 있어서 다른 그룹(시험 그룹)에 주려면 같은 정책에 한 번 더 서명해야 한다. 그래서 그룹 안에서 PC 몇 대를 "시범 PC"로 표시해 두고, 서버가 같은 서명본을 시범 PC에 먼저, [전체 배포]를 누르면 나머지에 주는 것을 추천한다. 서명은 한 번이고 PC 쪽 확인은 그대로다.
2. **첫 관리자 설정 화면은 설치 코드가 있어야 열림(설계 보완)**: 설계는 첫 관리자를 설치 때 만들고 그 화면이 한 번 뒤 닫힌다고 정한다. 서버가 처음 뜬 뒤 누군가 먼저 그 화면에 들어오는 것을 막으려고, 서버가 처음 시작할 때 일회용 설치 코드를 서버 콘솔(로그)에 한 번 보여주고, 첫 설정 화면은 그 코드를 넣어야 계정을 만들게 하는 것을 추천한다. 관리 화면이 기본으로 localhost에서만 열리는 것과 함께 막는다.
3. **장치 인증서는 서버 자체 CA로 발급(설계 보완)**: 설계는 서버가 PC 인증서를 발급한다고만 정한다. 서버 안에 장치 인증서 전용 CA 키를 두고(Data Protection으로 암호화해 저장) 발급하는 것을 추천한다. 이 CA 키가 새어도 할 수 있는 일은 "등록된 PC인 척 접속"뿐이고, 정책과 명령은 관리자 PC의 TPM 서명이 있어야 해서 위조할 수 없다. 회사에 AD CS 같은 사내 CA가 있으면 나중에 그쪽 발급으로 바꿀 수 있게 발급 부분을 인터페이스로 둔다. 서버 자신의 TLS 인증서(PC가 확인하는 쪽)는 이 CA와 따로다.
4. **2단계 인증 다시 받기는 작업마다 새 코드(설계 보완)**: 배포, 여러 PC 명령, 토큰 만들기, 사용자·서명 키 관리 직전에 매번 TOTP 코드를 받고, 같은 30초 구간의 코드는 한 번만 받는다. "몇 분 동안은 다시 묻지 않음" 같은 유예는 두지 않는 것을 추천한다. 이런 작업은 자주 하지 않아서 불편이 작다.

그 밖에 정한 값: 체크인 60초(응답의 `NextCheckInSeconds`, 기본값을 900에서 60으로 바꿈), 에이전트 API 8443·관리 화면 9443 포트, 로그인 5회 실패 시 15분 잠금, 인증서 갱신은 만료 30일 전, 실행한 명령 id는 PC에 30일 보관, 감사 기록은 자동으로 지우지 않음(설계가 90일 삭제를 정한 것은 상태 기록뿐), 대화형 서버 렌더링(Blazor Server). Intune이나 그룹 정책이 있는지는 5단계 설치 때 확인한다.

### 5. 이 환경에서 확인할 수 없는 것

- PC 쪽 키를 Windows 인증서 저장소에 내보내기 불가로 만들고 그 키로 상호 TLS 접속하는 것은 Windows에서만 확인된다. Linux 테스트는 메모리 안 키를 쓰고, Windows CI에서 실제 저장소 시험을 넣되 관리자 권한이 필요하면 건너뛰고 이유를 남긴다.
- 웹 화면을 실제 브라우저로 보는 것(배치, 글꼴)과 휴대폰 인증 앱으로 TOTP를 등록하는 것. 테스트는 코드를 계산해 넣는다.
- 사내 서버에서 Windows 서비스로 설치해 돌리는 것, 사내망·VPN을 거친 실제 PC 수백 대의 부하.
- 컨테이너 이미지는 이 환경에 Docker 데몬이 없어 CI(Linux)에서만 빌드하고 띄워 본다. 회사 서버에서 인증서와 데이터 볼륨을 붙여 띄우는 것은 확인하지 못한다.

### 6. 구현하며 달라진 점

계획과 다르게 구현했거나 계획에 없던 것을 더한 부분이다. 설계의 동작을 바꾼 것은 없다.

- 통합 테스트는 `Microsoft.AspNetCore.Mvc.Testing` 대신 `TestHost`로 실제 조립(`ServerHost`)을 띄운다. 웹 화면도 bUnit 대신 서버가 먼저 그린 HTML을 HTTP로 받아 확인한다(로그인 쿠키, 위조 방지, 유휴 로그아웃, 보기 전용 계정의 버튼까지 실제 경로로 본다).
- PC 쪽 등록 토큰은 설정 파일이 아니라 `enrollment-token.txt` 파일에서 읽고, 등록이 끝나면 지운다(설정 파일을 서비스가 고쳐 쓰지 않게).
- 원격 [기본값 복원] 명령은 PC 설정 프로그램의 [기본값 복원] 버튼과 같은 일을 한다.
- 서버 주소와 확인 값은 서비스가 시작할 때 읽는다(바꾸면 서비스를 다시 시작).
- 관리 화면 비밀번호는 12자 이상, 서로 다른 글자 4개 이상.
- 사용자 화면은 계정 만들기, 비활성화·다시 쓰기, 잠금 해제만 한다(역할 바꾸기와 비밀번호 재설정은 없음. 필요하면 새 계정을 만들고 이전 계정을 비활성화).
- 2단계 인증을 다시 받을 때 틀린 코드도 로그인 실패 횟수에 들어간다(5회면 15분 잠금).
- 관리자가 만든 계정은 처음 로그인할 때 인증 앱을 등록한다(만드는 사람이 남의 인증 키를 보지 않게).
- 서버가 `NetSteer.App.Core`를 참조해, 웹 정책 편집이 3단계 설정 프로그램의 입력 검사(`RuleEditor`, `NetworkEditor`, `SettingsDraft`)를 그대로 쓴다. 이를 위해 `PolicyEditSession.Continue`(받은 본문을 이어서 고치기)를 더했다.
- 웹 편집 칸에 없는 값(규칙의 VPN 중 허용·도메인 경로·확인 대상, 네트워크의 DNS 서버·어댑터 MAC·설명)은 원래 값을 지킨다. 정책의 `Options` 절은 웹에서 고치지 않고 앞 버전 값을 그대로 둔다(3단계와 같음).
- 인증 앱 등록 QR 코드는 QRCoder 라이브러리로 SVG를 만든다.
- 관리 화면 응답에 보안 헤더(X-Frame-Options DENY, nosniff, CSP frame-ancestors 'none', Referrer-Policy no-referrer, 캐시 금지)를 붙인다.
- 열린 화면의 30분 유휴는 쿠키만이 아니라 화면 연결(회로)의 입력 시각으로도 본다. 브라우저 스크립트가 꺼져 있어도 서버가 끊는다.
- 배포 형태: 루트 `Dockerfile`(데이터는 `/data` 볼륨, 비root 사용자)과 `docs/server-install.md`(Docker, Windows 서비스 등록 방법). CI에 컨테이너 이미지를 만들고 띄워 관리 화면이 응답하는지 보는 작업을 더했다.

## 5단계(설치 파일과 마무리) 계획 문서

### 1. 기능 개요

PC용 설치 파일(MSI) 하나와 서버용 Windows 설치 파일, 그리고 프로그램이 켜지지 않을 때 쓰는 복구 스크립트를 만든다. 설계의 "권한, 배포, 영속성", "PC 등록 순서", "PC가 지키는 금지 규칙"이 설치 파일에 요구하는 것을 채운다.

- PC MSI는 서비스(`NetSteer.Service`, 자동 시작, SYSTEM), 설정 프로그램과 트레이(`NetSteer.exe`), 서명 도구(`netsteer-policy`), 복구 스크립트를 설치한다. 설치할 때 UAC는 한 번이다.
- 설치 때 받은 값(모드, 그룹, 서버 주소와 확인 값, 정책 공개 키, 등록 토큰, 공유 정책 파일 주소, 보호 목록)을 `C:\ProgramData\NetSteer`에 써 두고, 폴더 권한을 SYSTEM과 Administrators만 쓸 수 있게 맞춘다. 등록 토큰은 설치 로그에 남지 않게 숨긴다(`MsiHiddenProperties`).
- 무인 설치(`msiexec /qn`)로 회사 관리 도구(Intune, GPO, SCCM)에서도 배포할 수 있다.
- 제거하면 먼저 기본값으로 복원(프로그램이 넣은 경로·NRPT·방화벽 규칙 삭제, 메트릭 자동, DHCP 갱신)한 뒤 파일을 지운다.
- 업그레이드는 서명된 MSI로만 한다(주 업그레이드, 설정과 등록 상태는 그대로).
- 앱별 경로 드라이버(2단계)는 선택 항목 자리만 둔다. 지금은 설치할 드라이버가 없어 고를 수 없게 두고, `INSTALL_DRIVER=1`을 받으면 설치 로그에 "아직 없음"을 남긴다.
- CI(Windows)가 MSI를 만들어 결과물로 올린다. 코드 서명은 CI에서 하지 않는다(서명 키를 빌드 시스템에 두지 않는다는 설계 결정). 서명은 서명 인증서가 있는 PC에서 스크립트로 한다.

### 2. 인터페이스 설계

새 폴더와 프로젝트

| 위치 | 내용 |
| --- | --- |
| `installer/NetSteer.Pc/` | PC MSI(WiX). 서비스 등록, 시작 메뉴, 트레이 자동 시작, 폴더 권한, 사용자 지정 작업 연결 |
| `installer/NetSteer.Server/` | 서버 MSI(WiX). 서버 서비스 등록, 방화벽 규칙(8443 전체, 9443 관리자 대역), 데이터 폴더 권한 |
| `src/NetSteer.Setup/` | 설치 때 쓰는 일(.NET 10 라이브러리). 설치 값 검사, ProgramData 파일 쓰기, 폴더 권한, "NetSteer Operators" 그룹 만들기. Linux에서 단위 테스트 |
| `NetSteer.Service.exe setup` / `reset` | 서비스 실행 파일의 설치용 명령. `setup`은 표준 입력으로 설치 값(JSON)을 받아 `NetSteer.Setup`을 부른다. `reset`은 기본값으로 복원(제거 전, 복구 스크립트에서) |
| `installer/CustomActions/` | MSI 사용자 지정 작업(WiX DTF, .NET Framework 4.8). 하는 일은 `NetSteer.Service.exe setup`을 띄우고 설치 값을 표준 입력으로 넘기는 것뿐이다. 토큰이 명령줄(다른 프로세스가 볼 수 있음)이나 로그에 나오지 않게 한다 |
| `tools/Reset-NetSteer.ps1` | 복구 스크립트. 서비스가 있으면 `NetSteer.Service.exe reset`, 실행 파일이 망가졌으면 저널 없이 할 수 있는 만큼(프로그램 이름표가 붙은 방화벽 규칙과 NRPT 규칙 삭제, 메트릭 자동, DHCP 갱신) |
| `tools/Sign-Release.ps1` | 서명 인증서가 있는 PC에서 실행 파일과 MSI에 서명(`signtool`, 인증서 저장소나 하드웨어 토큰의 인증서, 타임스탬프) |

PC MSI 설치 값(속성)

```
MODE=standalone|managed             기본 standalone
GROUP=team-a                        관리 모드 그룹(정책 안의 그룹 ID와 같아야 적용)
SERVER_URL=https://netsteer.corp.example:8443    중앙 서버(D 방식)
SERVER_PIN=<64자리 16진수>           서버 확인 값(서버 공개 키 SHA-256) — 또는
SERVER_CA=<PEM 파일 경로>            서버 인증서를 발급한 사내 CA
ENROLL_TOKEN=<토큰>                  숨김 속성. 설치 로그·명령줄에 남지 않음. 서버에 등록되면 서비스가 지움
POLICY_URL=\\fileserver\netsteer\team-a.policy.json   공유 정책 파일(B 방식)
POLICY_KEYS=<.pub 파일 경로; 여러 개는 ;로>  정책·명령 서명 공개 키(최소 2개 권장)
PROTECTED_FILE=<json 경로>           보호 목록에 더할 앱·도메인·대역(정책으로는 늘리기만 가능)
OPERATORS=CORP\netsteer-ops          "NetSteer Operators" 그룹에 넣을 계정이나 그룹(선택)
TRAY_AUTOSTART=1                     로그인할 때 트레이 시작(기본 1)
INSTALL_DRIVER=0                     앱별 경로 드라이버(2단계). 지금은 자리만
```

설치 값 검사(`NetSteer.Setup.InstallValues.Validate`): 관리 모드는 그룹과 서버 주소 또는 정책 파일 주소가 있어야 하고, 서버 주소는 https만, 서버 확인 값은 지문이나 CA 중 하나, 공개 키 파일은 P-256 SPKI여야 한다. 틀리면 설치를 멈추고 이유를 보여준다(토큰 값은 이유에 넣지 않는다). 재설치·업그레이드 때 값을 안 주면 이미 있는 설정을 그대로 둔다.

설치 때 쓰는 파일(서비스가 이미 읽는 형식 그대로)

```
C:\ProgramData\NetSteer\config.json            management(mode, group, serverUrl, serverPin, serverCaFile, policyUrl)
C:\ProgramData\NetSteer\keys\*.pub             정책 서명 공개 키
C:\ProgramData\NetSteer\protected.json         더한 보호 목록
C:\ProgramData\NetSteer\enrollment-token.txt   등록 토큰(등록되면 서비스가 지움)
C:\ProgramData\NetSteer\server-ca.pem          SERVER_CA를 주면 복사
```

폴더 권한: 상속을 끊고 SYSTEM·Administrators 모든 권한, Users는 `config.json`과 상태 읽기만(설계의 "일반 사용자는 읽기만"). `keys`, `journal`, `agent`, `enrollment-token.txt`는 SYSTEM·Administrators만.

MSI 순서: 파일 복사 → 서비스 등록(아직 시작 안 함) → `setup`(SYSTEM, 지연 실행) → 서비스 시작. 제거: 서비스 중지 전에 `reset` → 서비스 중지·삭제 → 파일 삭제. `reset`이 실패해도 제거는 계속하고, 복구 스크립트를 쓰라고 로그와 이벤트 로그에 남긴다.

서버 MSI 속성: `DATA_DIR`(기본 `C:\ProgramData\NetSteer\Server`), `ADMIN_RANGES`(관리 화면 대역, `;`로), `SERVER_NAMES`, `CERT_FILE`·`CERT_PASSWORD`(숨김). 설치하면 `appsettings.Production.json`을 쓰고 서비스를 시작한다. 설치 코드와 서버 확인 값은 이벤트 로그에서 본다(4단계 `docs/server-install.md`).

### 3. 테스트 범위

설치 값과 파일(Linux 단위 테스트, `NetSteer.Setup`)

- [MUST] 관리 모드에 그룹이나 주소가 없으면, 서버 주소가 http면, 지문 모양이 틀리면, 공개 키가 P-256이 아니면 거부하고 이유에 토큰 값이 없다
- [MUST] 쓴 `config.json`, `keys\*.pub`, `protected.json`을 서비스의 기존 읽기 코드(`ServiceFiles`, `AgentFiles`)가 그대로 읽는다
- [MUST] 재설치·업그레이드에서 값을 안 주면 기존 설정과 등록 상태를 건드리지 않고, 준 값만 바꾼다
- [MUST] `setup` 명령은 표준 입력으로 값을 받고, 명령줄 인수로 토큰을 받지 않는다. 실패해도 출력과 예외에 토큰이 없다
- [MUST] `reset` 명령이 엔진의 기본값 복원을 부른다(가짜 Platform)
- [MUST] 폴더 권한 계산(누구에게 무엇을)은 순수 함수로 두고 단위 테스트. 실제 ACL 적용은 Windows CI에서 임시 폴더로 시험

MSI(Windows CI)

- [MUST] PC MSI와 서버 MSI가 빌드된다(경고 없이). 결과물로 올린다
- [MUST] `ENROLL_TOKEN`이 `MsiHiddenProperties`에 있다(만든 MSI의 Property 표를 읽어 확인)
- [OPTIONAL] CI 러너에서 PC MSI를 무인 설치 → 서비스 등록·파일·권한 확인 → 제거 후 파일과 서비스가 없는지 확인. 러너의 네트워크 설정을 바꾸지 않게 단독 모드, 규칙 없이

복구 스크립트

- [MUST] PowerShell 문법 검사(`pwsh -NoProfile -Command`로 구문 분석)와 `-WhatIf`로 무엇을 지울지 보여 주는 모드

### 4. 열린 질문과 결정

2026년 12월 17일 GB님 답: 네 가지 모두 추천대로 한다. 회사에 코드 서명 인증서가 있는지는 아직 정해지지 않았다(서명 없는 MSI와 서명 스크립트까지 만든다).

1. **코드 서명 인증서**: 설계는 프로그램과 MSI를 서명하고 서명 키를 저장소와 빌드 시스템에 두지 않는다고 정한다. 지금 회사에 코드 서명 인증서(또는 EV 인증서)가 있는지에 따라 달라진다. 추천: CI는 서명 안 한 MSI를 만들고, 서명은 인증서가 있는 PC에서 `tools/Sign-Release.ps1`로 한다. 인증서가 아직 없으면 시험 배포는 서명 없이 하고(SmartScreen 경고가 뜬다), 회사 배포 전에 인증서를 마련한다.
2. **.NET 런타임을 MSI에 넣을지**: 회사 PC에 .NET 10 데스크톱 런타임이 깔려 있다고 기대할 수 없다. 추천: 프로그램과 함께 런타임을 넣는 자체 포함 배포(MSI가 약 80~120MB로 커지지만, 따로 설치할 것이 없고 MSI 하나로 업데이트된다). 다른 안은 런타임을 따로 깔아야 하는 작은 MSI(약 10MB)다.
3. **제거할 때 남길 것**: 설계는 "제거 시 기본값으로 복원 후 삭제"라고만 정한다. 추천: 복원 후 프로그램 파일, 저널, 받은 정책, 등록 상태, 장치 인증서(Windows 인증서 저장소)까지 모두 지운다. 다시 설치하면 새 PC로 등록한다(서버에서는 이전 PC를 폐기). 설정만 남기고 싶으면 `KEEP_SETTINGS=1`로 `config.json`과 로컬 규칙을 남긴다.
4. **설치 파일 도구(WiX) 버전**: WiX 6.0.0부터는 WiX로 만든 제품으로 수익을 내는 조직에 유지 관리 비용(Open Source Maintenance Fee)을 요구한다. 사내용 도구가 여기에 드는지는 회사가 판단해야 한다. 추천: 비용 조건이 없는 마지막 버전인 WiX 5를 쓴다. 문법이 거의 같아 나중에 회사가 비용을 내기로 하면 6 이상으로 쉽게 옮긴다.

그 밖에 정한 값: 트레이 자동 시작 기본 켬, "NetSteer Operators" 그룹은 비워 두고 `OPERATORS`로 넣을 수 있음, 서비스 실패 시 1분 뒤 다시 시작(세 번까지), 주 업그레이드(같은 제품 코드 계열, 낮은 버전으로 내리기 막음), 설치 폴더 `C:\Program Files\NetSteer`. Intune이나 그룹 정책을 쓰는지는 설계대로 설치 방법만 달라지고 MSI는 같다.

### 5. 이 환경에서 확인할 수 없는 것

- MSI 빌드와 설치·제거는 Windows에서만 된다. 이 환경(Linux)에서는 WiX 원본과 사용자 지정 작업, `NetSteer.Setup` 단위 테스트까지만 확인하고, MSI는 Windows CI에서 만든다.
- 실제 회사 PC에서 UAC 한 번으로 설치되는지, 회사 보안 프로그램이 서명 안 한 MSI를 막는지, Intune·GPO로 무인 설치가 되는지.
- 코드 서명(인증서가 이 환경에 없고, 두지도 않는다)과 SmartScreen 경고.
- 복구 스크립트를 실제로 망가진 PC에서 돌리는 것.

### 6. 구현하며 달라진 점

계획과 다르게 구현했거나 계획에 없던 것을 더한 부분이다. 설계의 동작을 바꾼 것은 없다.

- 설치 코드는 새 프로젝트 `src/NetSteer.Setup` 대신 서비스 안 `src/NetSteer.Service/Setup`(네임스페이스 `NetSteer.Service.Setup`)에 두었다. `setup` 명령이 서비스 실행 파일 안에 있고, 서비스의 `ServiceFiles`·`AgentFiles`·`Engine`을 그대로 써서 프로젝트를 늘릴 이유가 없었다. 단위 테스트는 `tests/NetSteer.Tests/Service/Setup`에 있다.
- 사용자 지정 작업 프로젝트 이름은 `installer/SetupActions`(.NET Framework 4.7.2, x64)다. PC와 서버 MSI가 같이 쓴다. 띄울 실행 파일과 넘길 속성은 MSI가 정한다.
- 제거 명령은 `NetSteer.Service.exe uninstall [--keep-settings]`다(`reset` 뒤 데이터·장치 인증서·운영자 그룹 삭제). 되돌리기가 실패하면 데이터 폴더를 남기고 복구 스크립트를 그 폴더에 복사한 뒤 위치를 알린다. MSI는 이 실패에도 제거를 계속한다.
- 등록 토큰 파일은 데이터 폴더 맨 위(`enrollment-token.txt`)에 두되, 만들 때부터 SYSTEM·Administrators만 읽게 만든다(덮어쓰지 않고 지운 뒤 새로 만든다).
- 서버 MSI도 같은 방식으로 `NetSteer.Server.exe setup`(표준 입력으로 값)을 부른다. 서버 방화벽 규칙은 WiX 방화벽 확장 대신 이 명령이 `netsh`로 만든다. 저장된 설정의 포트와 관리 화면 대역을 그대로 따르고(업그레이드 때 값을 다시 주지 않아도 맞음), 규칙을 서버 실행 파일에만 적용한다. 관리 화면 대역이 없으면 관리 화면 규칙을 만들지 않는다(그때는 서버 자신에서만 열림). 제거 때 `NetSteer.Server.exe uninstall`이 규칙만 지우고, 서버 데이터와 설정 파일은 남긴다(PC 등록과 감사 기록을 잃지 않게).
- 트레이 자동 시작 값은 레지스트리(`HKLM\SOFTWARE\NetSteer`)에 기억해 업그레이드 때 유지한다.
- 시작 메뉴 바로 가기는 광고(advertised) 바로 가기다(모든 사용자 시작 메뉴, 설치 검사 경고 없이).
- 복구 스크립트와 설치 스크립트는 Windows PowerShell 5.1에서도 한글이 깨지지 않게 UTF-8(BOM)로 저장했다. CI에서 PowerShell 7과 5.1 모두로 `-WhatIf`를 돌린다.
- CI 설치 파일 작업은 계획의 [OPTIONAL]도 한다: PC MSI를 관리 모드 가짜 값(없는 서버 이름, 정책 없음)으로 무인 설치해 서비스·파일·설정·권한·그룹을 확인하고, 설치·제거 기록에 토큰이 없는지 본 뒤 제거한다. 서버 MSI도 설치해 방화벽 규칙을 보고 제거한다(`installer/Test-Installer.ps1`).
- 문서: `docs/pc-install.md`(설치 값, Intune·GPO·SCCM 배포, 제거, 복구, 빌드와 서명), `docs/server-install.md`에 서버 MSI.
