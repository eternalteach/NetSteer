using System.Net;
using NetSteer.Core.Addressing;

namespace NetSteer.Tests.Core;

public class IpPrefixTests
{
    [Theory]
    [InlineData("10.0.0.0/8", "10.0.0.0", 8)]
    [InlineData("fd12:3456::/48", "fd12:3456::", 48)]
    public void TryParse_accepts_normalized_cidr(string text, string network, int length)
    {
        Assert.True(IpPrefix.TryParse(text, out var prefix));
        Assert.Equal(IPAddress.Parse(network), prefix.Network);
        Assert.Equal(length, prefix.Length);
    }

    [Theory]
    [InlineData("10.0.0.1/8")]      // 호스트 비트
    [InlineData("10.0.0.0/33")]     // 범위 밖
    [InlineData("fd12::/129")]
    [InlineData("10.0.0.0/-1")]
    [InlineData("10.0.0.0")]        // 길이 없음
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("abc/8")]
    public void TryParse_rejects_invalid_input(string text)
    {
        Assert.False(IpPrefix.TryParse(text, out _));
    }

    [Theory]
    [InlineData("0.0.0.0/0", "203.0.113.9", true)]
    [InlineData("0.0.0.0/0", "2001:db8::1", false)]   // 다른 주소 체계
    [InlineData("10.20.0.5/32", "10.20.0.5", true)]
    [InlineData("10.20.0.5/32", "10.20.0.6", false)]
    [InlineData("10.0.0.0/8", "10.255.255.255", true)]
    [InlineData("10.0.0.0/8", "11.0.0.0", false)]
    [InlineData("::/0", "2001:db8::1", true)]
    [InlineData("2001:db8::1/128", "2001:db8::1", true)]
    [InlineData("2001:db8::1/128", "2001:db8::2", false)]
    [InlineData("fd12:3456::/48", "fd12:3456:0:1::9", true)]
    public void Contains_address_respects_prefix_length(string prefix, string address, bool expected)
    {
        Assert.Equal(expected, IpPrefix.Parse(prefix).Contains(IPAddress.Parse(address)));
    }

    [Fact]
    public void Contains_and_overlaps_between_prefixes()
    {
        var wide = IpPrefix.Parse("10.0.0.0/8");
        var narrow = IpPrefix.Parse("10.20.0.0/16");
        var other = IpPrefix.Parse("192.168.10.0/24");

        Assert.True(wide.Contains(narrow));
        Assert.False(narrow.Contains(wide));
        Assert.True(wide.Overlaps(narrow));
        Assert.True(narrow.Overlaps(wide));
        Assert.False(wide.Overlaps(other));
    }

    [Theory]
    [InlineData("0.0.0.0/0", true)]
    [InlineData("::/0", true)]
    [InlineData("10.0.0.0/8", false)]
    public void IsDefault_only_for_zero_length(string text, bool expected)
    {
        Assert.Equal(expected, IpPrefix.Parse(text).IsDefault);
    }

    [Fact]
    public void Host_prefix_for_address_uses_full_length()
    {
        Assert.Equal("10.1.2.3/32", IpPrefix.Host(IPAddress.Parse("10.1.2.3")).ToString());
        Assert.Equal("2001:db8::1/128", IpPrefix.Host(IPAddress.Parse("2001:db8::1")).ToString());
    }
}
