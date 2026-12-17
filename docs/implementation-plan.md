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
