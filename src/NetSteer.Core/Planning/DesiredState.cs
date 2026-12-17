using System.Net;
using System.Text.Json.Serialization;
using System.Net.Sockets;
using NetSteer.Core.Addressing;

namespace NetSteer.Core.Planning;

/// <summary>있어야 할 상태. 서비스가 이것과 지금 상태의 차이만 적용한다.</summary>
public sealed record DesiredState
{
    public static DesiredState Empty { get; } = new();

    public IReadOnlyList<MetricItem> Metrics { get; init; } = [];

    public IReadOnlyList<RouteItem> Routes { get; init; } = [];

    public IReadOnlyList<NrptItem> Nrpt { get; init; } = [];

    public IReadOnlyList<FirewallItem> Firewall { get; init; } = [];
}

/// <summary>NetSteer가 Windows에 만드는 항목 하나. Key가 같으면 같은 항목이다.</summary>
public interface IPlanItem
{
    string Key { get; }

    string Rule { get; }
}

/// <summary>어댑터의 주소 체계별 인터페이스 메트릭(수동 고정).</summary>
public sealed record MetricItem(Guid AdapterId, AddressFamily Family, int Metric) : IPlanItem
{
    public string Rule => "대표망";

    [JsonIgnore]
    public string Key => $"metric|{AdapterId}|{Family}";
}

/// <summary>활성 저장소에만 넣는 정적 경로. NextHop이 null이면 연결된 대역(on-link).</summary>
public sealed record RouteItem(IpPrefix Destination, Guid AdapterId, IPAddress? NextHop, int Metric, string Rule) : IPlanItem
{
    [JsonIgnore]
    public string Key => $"route|{Destination}|{AdapterId}|{NextHop}";
}

/// <summary>NRPT 규칙. 표시 이름은 "NetSteer:" + 규칙 이름.</summary>
public sealed record NrptItem(string Namespace, IReadOnlyList<IPAddress> Servers, string Rule) : IPlanItem
{
    [JsonIgnore]
    public string Key => $"nrpt|{Namespace}";

    [JsonIgnore]
    public string DisplayName => FirewallItem.NamePrefix + Rule;

    public bool SameValueAs(NrptItem other) =>
        other is not null && Key == other.Key && Servers.SequenceEqual(other.Servers);
}

/// <summary>
/// 영구 방화벽 차단 규칙. AppPath가 null이면 모든 프로그램, AdapterId가 null이면 모든 인터페이스,
/// RemotePrefixes가 비면 모든 목적지.
/// </summary>
public sealed record FirewallItem(string Name, string? AppPath, Guid? AdapterId, IReadOnlyList<IpPrefix> RemotePrefixes, string Rule) : IPlanItem
{
    public const string NamePrefix = "NetSteer:";

    [JsonIgnore]
    public string Key => $"fw|{Name}";

    public bool SameValueAs(FirewallItem other) =>
        other is not null && Key == other.Key && AppPath == other.AppPath && AdapterId == other.AdapterId
        && RemotePrefixes.SequenceEqual(other.RemotePrefixes);
}
