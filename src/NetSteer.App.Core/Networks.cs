using System.Net;
using System.Net.Sockets;
using NetSteer.Core.Addressing;
using NetSteer.Core.Configuration;
using NetSteer.Core.Host;
using NetSteer.Core.Planning;

namespace NetSteer.App.Core;

/// <summary>네트워크 화면.</summary>
public sealed class NetworksViewModel(SettingsDraft draft) : ObservableObject
{
    private string? _message;
    private IReadOnlyList<AdapterState> _adapters = [];

    public IReadOnlyList<NetworkRow> Rows => draft.Networks;

    public bool CanEdit => draft.CanEditNetworks;

    /// <summary>지금 연결된 어댑터(서비스 상태에서).</summary>
    public IReadOnlyList<AdapterState> Adapters
    {
        get => _adapters;
        set => Set(ref _adapters, value ?? []);
    }

    public string? Message
    {
        get => _message;
        private set => Set(ref _message, value);
    }

    /// <summary>
    /// "지금 붙어 있는 어댑터로 만들기": 현재 IPv4 대역, 게이트웨이, SSID를 채운다. 강한 식별(도메인 인증, 게이트웨이 MAC)은
    /// 사용자가 고르게 두고, 고를 수 있는 값은 GatewayMac과 Category로 알려 준다.
    /// </summary>
    public static NetworkProfile CreateFromAdapter(AdapterState adapter, IEnumerable<string> takenIds)
    {
        ArgumentNullException.ThrowIfNull(adapter);
        var taken = takenIds.ToHashSet(StringComparer.Ordinal);
        var kind = adapter.Kind switch
        {
            AdapterKind.Wifi => NetworkKind.Wifi,
            AdapterKind.Mobile => NetworkKind.Tethering,
            AdapterKind.Vpn => NetworkKind.Vpn,
            _ => NetworkKind.Wired,
        };
        var baseId = kind.ToString().ToLowerInvariant();
        var id = baseId;
        for (var n = 2; taken.Contains(id); n++)
        {
            id = $"{baseId}-{n}";
        }

        var ranges = adapter.Addresses
            .Where(a => a.Address.AddressFamily == AddressFamily.InterNetwork && !IsLinkLocal(a.Address))
            .Select(a => NetworkOf(a.Address, a.PrefixLength))
            .Distinct()
            .ToList();
        return new NetworkProfile
        {
            Id = id,
            Name = adapter.Ssid ?? adapter.Description,
            Kind = kind,
            ReadOnly = kind == NetworkKind.Vpn,
            Match = new NetworkMatch
            {
                Ssid = adapter.Ssid,
                IpRange = ranges,
                Gateway = adapter.Gateway(AddressFamily.InterNetwork),
            },
        };
    }

    /// <summary>편집 중인 조건이 지금 어느 어댑터와 맞는지(일치 여부 실시간 표시).</summary>
    public static IReadOnlyList<AdapterState> MatchingAdapters(NetworkProfile network, IReadOnlyList<AdapterState> adapters)
    {
        ArgumentNullException.ThrowIfNull(network);
        var host = new HostSnapshot { Adapters = adapters };
        var matches = NetworkMatcher.Match(new NetSteerConfig { Networks = [network] }, host);
        return [.. matches.Where(m => m.NetworkId == network.Id).Select(m => m.Adapter)];
    }

    public bool Save(NetworkProfile network, string? originalId)
    {
        ArgumentNullException.ThrowIfNull(network);
        Message = string.IsNullOrWhiteSpace(network.Id) || string.IsNullOrWhiteSpace(network.Name)
            ? "id와 이름을 넣어 주세요."
            : draft.SaveNetwork(network, originalId);
        Raise(nameof(Rows));
        return Message is null;
    }

    public bool Remove(string id)
    {
        Message = draft.RemoveNetwork(id);
        Raise(nameof(Rows));
        return Message is null;
    }

    private static bool IsLinkLocal(IPAddress address) => address.GetAddressBytes() is [169, 254, ..];

    private static IpPrefix NetworkOf(IPAddress address, int length)
    {
        var bytes = address.GetAddressBytes();
        for (var bit = length; bit < bytes.Length * 8; bit++)
        {
            bytes[bit / 8] &= (byte)~(0x80 >> (bit % 8));
        }

        return IpPrefix.Parse($"{new IPAddress(bytes)}/{length.ToString(System.Globalization.CultureInfo.InvariantCulture)}");
    }
}

/// <summary>대표망 순서 화면.</summary>
public sealed class PrimaryViewModel(SettingsDraft draft) : ObservableObject
{
    private string? _message;

    public IReadOnlyList<string> Order => draft.Primary.Order;

    /// <summary>"지정 대역만" 망: 대표망 순서에 있어도 대표망이 되지 않는다.</summary>
    public IReadOnlyList<string> RangesOnly => [.. draft.Combined.Networks.Where(n => n.RangesOnly).Select(n => n.Id)];

    /// <summary>실제로 대표망 후보가 되는 순서.</summary>
    public IReadOnlyList<string> EffectiveOrder => [.. Order.Where(id => !RangesOnly.Contains(id))];

    public string Probe => draft.Primary.Probe;

    public int Failures => draft.Primary.Failures;

    public bool CanEdit => draft.CanEditPrimary;

    public string? Message
    {
        get => _message;
        private set => Set(ref _message, value);
    }

    public bool Move(string id, int by)
    {
        var order = draft.Primary.Order.ToList();
        var index = order.IndexOf(id);
        var target = index + by;
        if (index < 0 || target < 0 || target >= order.Count)
        {
            return false;
        }

        (order[index], order[target]) = (order[target], order[index]);
        return Apply(draft.Primary with { Order = order });
    }

    public bool SetCheck(string probe, int failures)
    {
        if (!Uri.TryCreate(probe, UriKind.Absolute, out var uri) || uri.Scheme != "tcp" || uri.Port <= 0)
        {
            Message = "확인 주소는 tcp://주소:포트 모양이어야 합니다(예: tcp://1.1.1.1:443).";
            return false;
        }

        if (failures is < 1 or > 10)
        {
            Message = "연속 실패 횟수는 1~10이어야 합니다.";
            return false;
        }

        return Apply(draft.Primary with { Probe = probe, Failures = failures });
    }

    private bool Apply(PrimarySettings primary)
    {
        Message = draft.SetPrimary(primary);
        Raise(nameof(Order));
        Raise(nameof(EffectiveOrder));
        Raise(nameof(Probe));
        Raise(nameof(Failures));
        return Message is null;
    }
}
