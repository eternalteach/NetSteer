using System.Net;
using NetSteer.Core.Addressing;
using NetSteer.Core.Configuration;
using NetSteer.Tests.TestData;

namespace NetSteer.Tests.Core;

public class ConfigSerializerTests
{
    [Fact]
    public void Design_example_parses_and_round_trips()
    {
        var json = TestFiles.Read("design-example.json");

        var config = ConfigSerializer.Parse(json);

        Assert.Equal(5, config.Networks.Count);
        var corp = config.Networks[0];
        Assert.Equal("corp", corp.Id);
        Assert.Equal(NetworkKind.Wired, corp.Kind);
        Assert.Equal(MatchTrust.DomainAuthenticated, corp.Match.Trust);
        Assert.Equal(IpPrefix.Parse("10.20.0.0/16"), Assert.Single(corp.Match.IpRange));
        Assert.Equal(IPAddress.Parse("10.20.0.1"), corp.Match.Gateway);
        Assert.True(config.Networks[4].ReadOnly);
        Assert.Equal(NetworkKind.Vpn, config.Networks[4].Kind);

        Assert.Equal(4, config.Rules.Count);
        var corpRule = config.Rules[0];
        Assert.Equal(RuleType.Destination, corpRule.Type);
        Assert.Equal(RuleAction.Route, corpRule.Action);
        Assert.Equal("vpn", corpRule.Fallback);
        Assert.Equal(WhenDown.Block, corpRule.WhenDown);
        Assert.True(corpRule.Enabled);
        Assert.Equal(RuleAction.Deny, config.Rules[3].Action);
        Assert.Equal(IpPrefix.Parse("10.0.0.0/8"), Assert.Single(config.Rules[2].Except));

        Assert.Equal(["wifi", "corp", "tether"], config.Primary.Order);
        Assert.Equal(3, config.Primary.Failures);
        Assert.True(config.Options.Ipv6);
        Assert.Equal(30, config.Options.ConfirmSeconds);

        var again = ConfigSerializer.Parse(ConfigSerializer.Serialize(config));
        Assert.Equal(ConfigSerializer.Serialize(config), ConfigSerializer.Serialize(again));
    }
}
