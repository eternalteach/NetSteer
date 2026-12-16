using NetSteer.Core.Configuration;
using NetSteer.Tests.TestData;

namespace NetSteer.Tests.Core;

public class ConfigValidatorTests
{
    private static NetSteerConfig Example() => ConfigSerializer.Parse(TestFiles.Read("design-example.json"));

    [Fact]
    public void Design_example_is_valid()
    {
        Assert.Empty(ConfigValidator.Validate(Example()));
    }

    [Fact]
    public void Rule_pointing_to_unknown_network_is_an_error()
    {
        var config = Example() with
        {
            Rules = [new Rule { Name = "x", Targets = ["10.1.0.0/16"], Use = "nowhere", Fallback = "missing" }],
        };

        var issues = ConfigValidator.Validate(config);

        Assert.Contains(issues, i => i.Code == IssueCode.UnknownNetwork && i.Subject == "x" && i.Message.Contains("nowhere", StringComparison.Ordinal));
        Assert.Contains(issues, i => i.Code == IssueCode.UnknownNetwork && i.Message.Contains("missing", StringComparison.Ordinal));
    }

    [Fact]
    public void Duplicate_network_ids_are_an_error()
    {
        var example = Example();
        var config = example with { Networks = [.. example.Networks, example.Networks[0] with { Name = "copy" }] };

        Assert.Contains(ConfigValidator.Validate(config), i => i.Code == IssueCode.DuplicateId && i.Subject == "corp");
    }

    [Theory]
    [InlineData(RuleType.Destination, "10.0.0.1/8")]
    [InlineData(RuleType.Destination, "domain:")]
    [InlineData(RuleType.Destination, "not-a-target")]
    [InlineData(RuleType.App, "")]
    [InlineData(RuleType.App, "relative\\tool.exe")]
    public void Invalid_targets_are_errors(RuleType type, string target)
    {
        var config = Example() with { Rules = [new Rule { Name = "bad", Type = type, Targets = [target], Use = "corp" }] };

        Assert.Contains(ConfigValidator.Validate(config), i => i.Code == IssueCode.InvalidTarget && i.Subject == "bad");
    }

    [Fact]
    public void Primary_order_with_unknown_network_is_an_error()
    {
        var example = Example();
        var config = example with { Primary = example.Primary with { Order = ["wifi", "ghost"] } };

        Assert.Contains(ConfigValidator.Validate(config), i => i.Code == IssueCode.UnknownNetwork && i.Message.Contains("ghost", StringComparison.Ordinal));
    }
}
