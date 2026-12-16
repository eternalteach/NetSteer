# NetSteer 1단계 구현 계획

기준: `docs/design.md` (커밋 4c59762, 보안 설계 포함). 설계와 다르게 가야 할 곳은 바꾸기 전에 확인을 받는다.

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
