using System.Net;
using System.Net.Sockets;
using NetSteer.Core.Host;
using NetSteer.Core.Planning;
using NetSteer.Platform;

namespace NetSteer.Tests.Support;

/// <summary>메모리 안의 가짜 Windows. 모든 쓰기를 Writes에 남기고, FailOn으로 특정 쓰기를 실패시킨다.</summary>
internal sealed class FakePlatform :
    IHostReader, IRouteStore, IMetricStore, INrptStore, IFirewallStore, IProbe, IDomainResolver, IRemoteSessions, IDhcp, IBestRoute
{
    /// <summary>주소 문자열 → Windows가 고를 실제 경로.</summary>
    public Dictionary<string, BestRoute> BestRoutes { get; } = new(StringComparer.Ordinal);

    public HostSnapshot Host { get; set; } = new();

    public List<RouteItem> RouteTable { get; } = [];

    public Dictionary<(Guid, AddressFamily), InterfaceMetric> MetricTable { get; } = [];

    public Dictionary<string, NrptItem> NrptTable { get; } = new(StringComparer.Ordinal);

    public Dictionary<string, FirewallItem> FirewallTable { get; } = new(StringComparer.Ordinal);

    public List<string> Writes { get; } = [];

    /// <summary>Writes에 남길 문자열이 이 조건에 맞으면 예외를 던진다.</summary>
    public Func<string, bool> FailOn { get; set; } = _ => false;

    public Dictionary<string, bool> ProbeResults { get; } = new(StringComparer.Ordinal);

    public List<string> Probed { get; } = [];

    public Dictionary<string, IReadOnlyList<IPAddress>> Dns { get; } = new(StringComparer.OrdinalIgnoreCase);

    public List<IPAddress> RemotePeers { get; } = [];

    public bool GroupPolicyNrpt { get; set; }

    public bool FirewallLocalRules { get; set; } = true;

    public PlatformServices Services() => new(this, this, this, this, this, this, this, this, this) { BestRoute = this };

    public BestRoute? Find(IPAddress destination) => BestRoutes.GetValueOrDefault(destination.ToString());

    public HostSnapshot ReadHost() => Host with { FirewallLocalRulesApply = FirewallLocalRules };

    IReadOnlyList<RouteItem> IRouteStore.List() => [.. RouteTable];

    public void Add(RouteItem route)
    {
        Write($"route+ {route.Destination} {route.AdapterId}");
        RouteTable.Add(route with { Rule = "" });
    }

    public void Remove(RouteItem route)
    {
        Write($"route- {route.Destination} {route.AdapterId}");
        RouteTable.RemoveAll(r => r.Key == route.Key);
    }

    public InterfaceMetric Read(Guid adapterId, AddressFamily family) =>
        MetricTable.TryGetValue((adapterId, family), out var m) ? m : new InterfaceMetric(25, true);

    public void Pin(Guid adapterId, AddressFamily family, int metric)
    {
        Write($"metric {adapterId} {family} {metric}");
        MetricTable[(adapterId, family)] = new InterfaceMetric(metric, false);
    }

    public void RestoreAutomatic(Guid adapterId, AddressFamily family)
    {
        Write($"metric-auto {adapterId} {family}");
        MetricTable[(adapterId, family)] = new InterfaceMetric(25, true);
    }

    IReadOnlyList<NrptItem> INrptStore.ListOwned() => [.. NrptTable.Values];

    public void Upsert(NrptItem item)
    {
        Write($"nrpt {item.Namespace}");
        NrptTable[item.Namespace] = item;
    }

    void INrptStore.Remove(string ns)
    {
        Write($"nrpt- {ns}");
        NrptTable.Remove(ns);
    }

    public bool GroupPolicyNrptPresent() => GroupPolicyNrpt;

    IReadOnlyList<FirewallItem> IFirewallStore.ListOwned() => [.. FirewallTable.Values];

    public void Upsert(FirewallItem item)
    {
        Write($"fw {item.Name}");
        FirewallTable[item.Name] = item;
    }

    void IFirewallStore.Remove(string name)
    {
        Write($"fw- {name}");
        FirewallTable.Remove(name);
    }

    public bool LocalRulesApply() => FirewallLocalRules;

    public Task<bool> TryConnectAsync(Uri target, TimeSpan timeout, CancellationToken cancellationToken)
    {
        var key = target.ToString().TrimEnd('/');
        Probed.Add(key);
        return Task.FromResult(!ProbeResults.TryGetValue(key, out var ok) || ok);
    }

    public Task<IReadOnlyList<IPAddress>> ResolveAsync(string domain, CancellationToken cancellationToken) =>
        Dns.TryGetValue(domain, out var a) ? Task.FromResult(a) : throw new SocketException((int)SocketError.HostNotFound);

    public IReadOnlyList<IPAddress> ActiveRemotePeers() => [.. RemotePeers];

    public void Renew(Guid adapterId) => Write($"dhcp {adapterId}");

    private void Write(string entry)
    {
        if (FailOn(entry))
        {
            throw new InvalidOperationException($"가짜 실패: {entry}");
        }

        Writes.Add(entry);
    }
}
