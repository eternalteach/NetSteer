using System.Globalization;
using System.Net;
using System.Net.Sockets;
using NetSteer.Core.Addressing;

namespace NetSteer.Core.Host;

/// <summary>"지금 PC 상태". NetSteer.Platform이 Windows에서 읽어 채운다.</summary>
public sealed record HostSnapshot
{
    public IReadOnlyList<AdapterState> Adapters { get; init; } = [];

    public VpnState Vpn { get; init; } = VpnState.None;

    /// <summary>그룹 정책이 로컬 방화벽 규칙 병합을 막으면 false.</summary>
    public bool FirewallLocalRulesApply { get; init; } = true;

    /// <summary>앱별 출구 지정 WFP 드라이버가 설치되어 로드됐는지.</summary>
    public bool DriverAvailable { get; init; }

    /// <summary>도메인 규칙의 도메인을 그 망의 DNS로 해석한 결과.</summary>
    public IReadOnlyDictionary<string, IReadOnlyList<IPAddress>> ResolvedDomains { get; init; } =
        new Dictionary<string, IReadOnlyList<IPAddress>>();
}

public enum AdapterKind
{
    Ethernet,
    Wifi,
    Mobile,
    Vpn,
    Other,
}

/// <summary>Windows 네트워크 위치 인식(NLA) 분류.</summary>
public enum NlaCategory
{
    Public,
    Private,
    DomainAuthenticated,
}

public sealed record AdapterState
{
    /// <summary>어댑터 GUID. 인터페이스 번호와 달리 다시 꽂아도 같다.</summary>
    public Guid Id { get; init; }

    public ulong Luid { get; init; }

    public string Description { get; init; } = "";

    public string Mac { get; init; } = "";

    public AdapterKind Kind { get; init; }

    public bool IsUp { get; init; }

    public IReadOnlyList<AdapterAddress> Addresses { get; init; } = [];

    public IReadOnlyList<IPAddress> Gateways { get; init; } = [];

    public string? GatewayMac { get; init; }

    public IReadOnlyList<IPAddress> DnsServers { get; init; } = [];

    public string? DnsSuffix { get; init; }

    public string? Ssid { get; init; }

    public NlaCategory Category { get; init; }

    public int Ipv4Metric { get; init; }

    public int Ipv6Metric { get; init; }

    public bool AutomaticMetric { get; init; } = true;

    public IPAddress? Gateway(AddressFamily family) => Gateways.FirstOrDefault(g => g.AddressFamily == family);

    public bool HasAddress(AddressFamily family) =>
        Addresses.Any(a => a.Address.AddressFamily == family && !a.Address.IsIPv6LinkLocal);
}

/// <summary>어댑터에 붙은 주소와 그 대역 길이.</summary>
public sealed record AdapterAddress(IPAddress Address, int PrefixLength)
{
    public static AdapterAddress Parse(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        var slash = text.IndexOf('/', StringComparison.Ordinal);
        return new AdapterAddress(IPAddress.Parse(text[..slash]), int.Parse(text[(slash + 1)..], CultureInfo.InvariantCulture));
    }
}

public sealed record VpnState
{
    public static VpnState None { get; } = new();

    public bool Connected { get; init; }

    /// <summary>VPN이 기본 경로를 가져간 전체 터널.</summary>
    public bool FullTunnel { get; init; }

    public bool AlwaysOn { get; init; }

    /// <summary>"VPN 외 통신 차단"이 켜져 있음.</summary>
    public bool BlocksOutside { get; init; }

    public IReadOnlyList<IPAddress> ServerAddresses { get; init; } = [];

    /// <summary>VPN 밖으로 보내는 규칙을 멈춰야 하는 상태.</summary>
    public bool TunnelsEverything => Connected && (FullTunnel || AlwaysOn);
}
