using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.Json.Serialization;

namespace NetSteer.Core.Addressing;

/// <summary>IPv4 또는 IPv6 대역(CIDR). 호스트 비트가 켜진 값은 만들 수 없다.</summary>
[JsonConverter(typeof(IpPrefixJsonConverter))]
public readonly record struct IpPrefix
{
    private IpPrefix(IPAddress network, int length)
    {
        Network = network;
        Length = length;
    }

    public IPAddress Network { get; }

    public int Length { get; }

    public AddressFamily Family => Network.AddressFamily;

    /// <summary>0.0.0.0/0 또는 ::/0.</summary>
    public bool IsDefault => Length == 0;

    public static IpPrefix DefaultIPv4 { get; } = Parse("0.0.0.0/0");

    public static IpPrefix DefaultIPv6 { get; } = Parse("::/0");

    public static IpPrefix Default(AddressFamily family) =>
        family == AddressFamily.InterNetwork ? DefaultIPv4 : DefaultIPv6;

    public static IpPrefix Parse(string text) =>
        TryParse(text, out var prefix) ? prefix : throw new FormatException($"'{text}'은 올바른 CIDR 대역이 아닙니다.");

    /// <summary>주소 하나만 담는 대역(/32 또는 /128).</summary>
    public static IpPrefix Host(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        return new IpPrefix(address, MaxLength(address.AddressFamily));
    }

    public static bool TryParse(string? text, [NotNullWhen(true)] out IpPrefix prefix)
    {
        prefix = default;
        if (string.IsNullOrWhiteSpace(text))
        {
            return false;
        }

        var slash = text.IndexOf('/', StringComparison.Ordinal);
        if (slash <= 0 || slash == text.Length - 1)
        {
            return false;
        }

        if (!IPAddress.TryParse(text.AsSpan(0, slash), out var address)
            || !int.TryParse(text.AsSpan(slash + 1), NumberStyles.None, CultureInfo.InvariantCulture, out var length))
        {
            return false;
        }

        if (address.IsIPv4MappedToIPv6 || (address.AddressFamily == AddressFamily.InterNetworkV6 && address.ScopeId != 0))
        {
            return false;
        }

        if (length > MaxLength(address.AddressFamily) || !HostBitsAreZero(address, length))
        {
            return false;
        }

        prefix = new IpPrefix(address, length);
        return true;
    }

    public bool Contains(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        return address.AddressFamily == Family && SamePrefixBits(Network, address, Length);
    }

    /// <summary>other 대역 전체가 이 대역 안에 있으면 true.</summary>
    public bool Contains(IpPrefix other) =>
        other.Family == Family && other.Length >= Length && SamePrefixBits(Network, other.Network, Length);

    public bool Overlaps(IpPrefix other) => Contains(other) || other.Contains(this);

    public override string ToString() => $"{Network}/{Length.ToString(CultureInfo.InvariantCulture)}";

    private static int MaxLength(AddressFamily family) => family == AddressFamily.InterNetwork ? 32 : 128;

    private static bool HostBitsAreZero(IPAddress address, int length)
    {
        Span<byte> bytes = stackalloc byte[16];
        address.TryWriteBytes(bytes, out var written);
        for (var bit = length; bit < written * 8; bit++)
        {
            if (GetBit(bytes, bit))
            {
                return false;
            }
        }

        return true;
    }

    private static bool SamePrefixBits(IPAddress a, IPAddress b, int length)
    {
        Span<byte> left = stackalloc byte[16];
        Span<byte> right = stackalloc byte[16];
        a.TryWriteBytes(left, out _);
        b.TryWriteBytes(right, out _);
        for (var bit = 0; bit < length; bit++)
        {
            if (GetBit(left, bit) != GetBit(right, bit))
            {
                return false;
            }
        }

        return true;
    }

    private static bool GetBit(ReadOnlySpan<byte> bytes, int bit) => (bytes[bit / 8] & (0x80 >> (bit % 8))) != 0;
}
