using System.Net;
using NetSteer.Core.Addressing;

namespace NetSteer.Core.Configuration;

/// <summary>설정 파일 하나: 네트워크, 규칙, 대표망, 옵션(설계 "설정 모델").</summary>
public sealed record NetSteerConfig
{
    public IReadOnlyList<NetworkProfile> Networks { get; init; } = [];

    public IReadOnlyList<Rule> Rules { get; init; } = [];

    public PrimarySettings Primary { get; init; } = new();

    public Options Options { get; init; } = new();

    public ManagementSettings? Management { get; init; }
}

public enum NetworkKind
{
    Wired,
    Wifi,
    Tethering,
    Equipment,
    Vpn,
}

/// <summary>사내 트래픽을 받는 망을 알아보는 강한 식별 방법.</summary>
public enum MatchTrust
{
    None,
    DomainAuthenticated,
    GatewayMac,
}

public sealed record NetworkProfile
{
    public required string Id { get; init; }

    public required string Name { get; init; }

    public NetworkKind Kind { get; init; }

    /// <summary>VPN처럼 NetSteer가 경로·메트릭·DNS를 바꾸지 않는 망.</summary>
    public bool ReadOnly { get; init; }

    /// <summary>대역 규칙이 보낸 대역만 쓰는 망. 대표망 후보에서 빠지고 나머지 트래픽은 다른 망으로 나간다(2단계).</summary>
    public bool RangesOnly { get; init; }

    public NetworkMatch Match { get; init; } = new();

    /// <summary>도메인 규칙에 쓸 이 망의 DNS 서버. 비우면 어댑터 값을 쓴다.</summary>
    public IReadOnlyList<IPAddress> Dns { get; init; } = [];
}

/// <summary>비워 둔 조건은 검사하지 않고, 채운 조건은 모두 맞아야 일치한다.</summary>
public sealed record NetworkMatch
{
    public string? AdapterId { get; init; }

    public string? AdapterMac { get; init; }

    /// <summary>어댑터 설명 패턴. *를 쓸 수 있고 대소문자를 구분하지 않는다.</summary>
    public string? AdapterDescription { get; init; }

    public IReadOnlyList<IpPrefix> IpRange { get; init; } = [];

    public IPAddress? Gateway { get; init; }

    public string? GatewayMac { get; init; }

    public string? Ssid { get; init; }

    public string? DnsSuffix { get; init; }

    public MatchTrust Trust { get; init; }
}

public enum RuleType
{
    Destination,
    App,
}

public enum RuleAction
{
    /// <summary>이 망으로 보냄.</summary>
    Route,

    /// <summary>이 망 사용 금지.</summary>
    Deny,
}

public enum WhenDown
{
    /// <summary>대표망으로 보냄.</summary>
    Primary,

    /// <summary>막음(방화벽).</summary>
    Block,
}

public sealed record Rule
{
    public required string Name { get; init; }

    public RuleType Type { get; init; }

    /// <summary>대역("10.0.0.0/8"), 도메인("domain:corp.local") 또는 앱 실행 파일 경로.</summary>
    public IReadOnlyList<string> Targets { get; init; } = [];

    public RuleAction Action { get; init; }

    public required string Use { get; init; }

    public string? Fallback { get; init; }

    public WhenDown WhenDown { get; init; }

    /// <summary>앱 규칙에서 제외할 목적지 대역.</summary>
    public IReadOnlyList<IpPrefix> Except { get; init; } = [];

    public bool Enabled { get; init; } = true;

    /// <summary>전체 터널 VPN이 연결된 동안에도 켜 둘지. 정책이 명시적으로 허용할 때만 true.</summary>
    public bool AllowOutsideVpn { get; init; }

    public DomainRouteSettings? DomainRoutes { get; init; }

    /// <summary>적용 후 연결을 시도해 볼 확인 대상(예: tcp://10.20.0.5:443).</summary>
    public string? Probe { get; init; }
}

/// <summary>도메인 규칙에서 해석된 IP를 /32·/128 경로로 만들지와 그 제한.</summary>
public sealed record DomainRouteSettings
{
    public bool Enabled { get; init; }

    public IReadOnlyList<IpPrefix> AllowedRanges { get; init; } = [];

    public int MaxRoutes { get; init; } = 32;
}

public enum OtherDefaultsHandling
{
    RaiseMetric,
}

public enum PrimaryFailureAction
{
    Notify,
}

public sealed record PrimarySettings
{
    public IReadOnlyList<string> Order { get; init; } = [];

    public OtherDefaultsHandling OtherDefaults { get; init; } = OtherDefaultsHandling.RaiseMetric;

    public PrimaryFailureAction OnFailure { get; init; } = PrimaryFailureAction.Notify;

    public string Probe { get; init; } = "tcp://1.1.1.1:443";

    public int Failures { get; init; } = 3;
}

public sealed record Options
{
    public bool Ipv6 { get; init; } = true;

    public int ConfirmSeconds { get; init; } = 30;

    public bool AutoRollback { get; init; } = true;

    public bool BlockInternetWhenPrimaryDown { get; init; }

    public int LogRetentionDays { get; init; } = 30;

    public bool ShowTrayOnStart { get; init; } = true;
}

public enum ManagementMode
{
    Standalone,
    Managed,
}

public sealed record ManagementSettings
{
    public ManagementMode Mode { get; init; }

    /// <summary>이 PC의 정책 그룹. 서명된 정책 안의 그룹 ID와 같아야 적용한다(설치 때 정한다).</summary>
    public string? Group { get; init; }

    /// <summary>공유 정책 파일 주소(B 방식).</summary>
    public string? PolicyUrl { get; init; }

    /// <summary>중앙 관리 서버 주소(D 방식). https만.</summary>
    public string? ServerUrl { get; init; }

    /// <summary>서버 TLS 인증서 공개 키(SPKI)의 SHA-256 지문(16진수). 서버가 처음 시작할 때 보여주는 값이다.</summary>
    public string? ServerPin { get; init; }

    /// <summary>지문 대신 서버를 확인할 사내 CA 인증서 파일(PEM) 경로.</summary>
    public string? ServerCaFile { get; init; }

    public int RefreshMinutes { get; init; } = 15;
}
