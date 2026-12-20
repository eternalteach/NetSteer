using System.Net.Sockets;
using NetSteer.Core.Host;

namespace NetSteer.Core.Planning;

/// <summary>
/// Windows 10과 Windows Server 2016부터 어댑터 목록(GetAdaptersAddresses) 순서는 인터페이스 메트릭이 정한다.
/// 계획대로 메트릭을 바꾼 뒤 기대하는 순서를 계산하고, Windows가 실제로 돌려준 순서와 비교한다(2단계 기능 나).
/// </summary>
public static class AdapterOrder
{
    /// <summary>연결되어 주소가 있는 어댑터의 기대 순서. 메트릭을 바꾸는 어댑터는 계획 값, 안 바꾸는 어댑터(VPN 등)는 지금 값으로 정렬한다.</summary>
    public static IReadOnlyList<Guid> Expected(HostSnapshot host, DesiredState desired)
    {
        ArgumentNullException.ThrowIfNull(host);
        ArgumentNullException.ThrowIfNull(desired);
        return [.. Ranked(host, desired).Select(r => r.Id)];
    }

    /// <summary>Windows 목록에서 기대 순서와 어긋난 곳이 있으면 경고. 메트릭이 같은 어댑터끼리의 순서와 한쪽에만 있는 어댑터는 따지지 않는다.</summary>
    public static Issue? Compare(IReadOnlyList<Guid> expected, HostSnapshot actual)
    {
        ArgumentNullException.ThrowIfNull(expected);
        ArgumentNullException.ThrowIfNull(actual);
        var rank = expected.Select((id, i) => (id, i)).ToDictionary(x => x.id, x => x.i);
        var listed = actual.Adapters.Where(a => rank.ContainsKey(a.Id)).Select(a => rank[a.Id]).ToList();
        for (var i = 1; i < listed.Count; i++)
        {
            if (listed[i] < listed[i - 1])
            {
                return Mismatch();
            }
        }

        return null;
    }

    /// <summary>적용 전 상태와 계획으로 기대 순서를 만들어 적용 뒤 목록과 비교한다. 같은 메트릭 묶음 안의 순서는 Windows가 정하므로 따지지 않는다.</summary>
    public static Issue? Compare(HostSnapshot before, DesiredState desired, HostSnapshot after)
    {
        ArgumentNullException.ThrowIfNull(before);
        ArgumentNullException.ThrowIfNull(desired);
        ArgumentNullException.ThrowIfNull(after);
        var ranked = Ranked(before, desired).ToList();
        var groups = ranked.GroupBy(r => r.Metric).OrderBy(g => g.Key).ToList();
        var groupOf = new Dictionary<Guid, int>();
        for (var g = 0; g < groups.Count; g++)
        {
            foreach (var r in groups[g])
            {
                groupOf[r.Id] = g;
            }
        }

        var listed = after.Adapters.Where(a => groupOf.ContainsKey(a.Id)).Select(a => groupOf[a.Id]).ToList();
        for (var i = 1; i < listed.Count; i++)
        {
            if (listed[i] < listed[i - 1])
            {
                return Mismatch();
            }
        }

        return null;
    }

    private static Issue Mismatch() =>
        Issue.Warning(IssueCode.AdapterOrderMismatch, "대표망",
            "Windows 어댑터 목록 순서가 NetSteer가 정한 순서와 다릅니다. 첫 번째 어댑터를 고르는 앱은 다른 망의 IP를 쓸 수 있습니다.");

    private static IEnumerable<(Guid Id, int Metric)> Ranked(HostSnapshot host, DesiredState desired)
    {
        var planned = desired.Metrics.ToLookup(m => m.AdapterId);
        return host.Adapters
            .Where(a => a.IsUp && a.Addresses.Count > 0)
            .Select((a, index) => (a.Id, Metric: MetricOf(a, planned[a.Id]), index))
            .OrderBy(x => x.Metric)
            .ThenBy(x => x.index)
            .Select(x => (x.Id, x.Metric));
    }

    /// <summary>목록 순서는 IPv4 메트릭을 먼저 따른다. IPv4 주소가 없는 어댑터는 IPv6 메트릭.</summary>
    private static int MetricOf(AdapterState adapter, IEnumerable<MetricItem> planned)
    {
        var family = adapter.HasAddress(AddressFamily.InterNetwork) ? AddressFamily.InterNetwork : AddressFamily.InterNetworkV6;
        var pinned = planned.FirstOrDefault(m => m.Family == family);
        if (pinned is not null)
        {
            return pinned.Metric;
        }

        return family == AddressFamily.InterNetwork ? adapter.Ipv4Metric : adapter.Ipv6Metric;
    }
}
