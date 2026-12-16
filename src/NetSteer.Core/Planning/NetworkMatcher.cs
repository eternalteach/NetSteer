using NetSteer.Core.Configuration;
using NetSteer.Core.Host;

namespace NetSteer.Core.Planning;

/// <summary>어댑터 하나와 그 어댑터가 붙은 네트워크. Strong은 사내 트래픽을 맡겨도 되는 강한 식별.</summary>
public sealed record AdapterMatch(AdapterState Adapter, string? NetworkId, bool Strong);

public static class NetworkMatcher
{
    /// <summary>연결된 어댑터마다 설정 순서상 처음 일치하는 네트워크를 찾는다.</summary>
    public static IReadOnlyList<AdapterMatch> Match(NetSteerConfig config, HostSnapshot host)
    {
        ArgumentNullException.ThrowIfNull(config);
        ArgumentNullException.ThrowIfNull(host);
        var result = new List<AdapterMatch>();
        foreach (var adapter in host.Adapters.Where(a => a.IsUp))
        {
            var network = config.Networks.FirstOrDefault(n => Matches(n.Match, adapter));
            result.Add(new AdapterMatch(adapter, network?.Id, network is not null && IsStrong(network, adapter)));
        }

        return result;
    }

    private static bool Matches(NetworkMatch m, AdapterState a)
    {
        if (m.AdapterId is not null && (!Guid.TryParse(m.AdapterId, out var id) || id != a.Id))
        {
            return false;
        }

        if (m.AdapterMac is not null && !SameMac(m.AdapterMac, a.Mac))
        {
            return false;
        }

        if (m.AdapterDescription is not null && !Wildcard.IsMatch(m.AdapterDescription, a.Description))
        {
            return false;
        }

        if (m.IpRange.Count > 0 && !a.Addresses.Any(addr => m.IpRange.Any(r => r.Contains(addr.Address))))
        {
            return false;
        }

        if (m.Gateway is not null && !a.Gateways.Contains(m.Gateway))
        {
            return false;
        }

        if (m.GatewayMac is not null && (a.GatewayMac is null || !SameMac(m.GatewayMac, a.GatewayMac)))
        {
            return false;
        }

        if (m.Ssid is not null && !string.Equals(m.Ssid, a.Ssid, StringComparison.Ordinal))
        {
            return false;
        }

        return m.DnsSuffix is null || string.Equals(m.DnsSuffix, a.DnsSuffix, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// 강한 식별: 도메인 인증(NLA) 또는 게이트웨이 MAC 확인, 또는 유선·장비망 어댑터를 GUID·MAC으로 고정한 경우.
    /// Wi-Fi 이름, IP 대역, 게이트웨이 IP만으로 알아본 망은 약한 식별이다(설계 "보안 설계").
    /// </summary>
    private static bool IsStrong(NetworkProfile network, AdapterState adapter)
    {
        var m = network.Match;
        if (network.Kind == NetworkKind.Vpn && adapter.Kind == AdapterKind.Vpn)
        {
            return true;   // VPN 클라이언트가 인증을 마친 뒤에 만드는 터널 어댑터
        }

        return m.Trust switch
        {
            MatchTrust.DomainAuthenticated => adapter.Category == NlaCategory.DomainAuthenticated,
            MatchTrust.GatewayMac => m.GatewayMac is not null,   // Matches()에서 이미 같은지 확인함
            _ => (m.AdapterId is not null || m.AdapterMac is not null) && adapter.Kind is AdapterKind.Ethernet && network.Kind is NetworkKind.Wired or NetworkKind.Equipment,
        };
    }

    private static bool SameMac(string a, string b) =>
        string.Equals(NormalizeMac(a), NormalizeMac(b), StringComparison.OrdinalIgnoreCase);

    private static string NormalizeMac(string mac) => mac.Replace("-", "", StringComparison.Ordinal).Replace(":", "", StringComparison.Ordinal);
}
