using System.Text.Json;
using NetSteer.Core.Addressing;
using NetSteer.Core.Configuration;
using NetSteer.Core.Planning;
using NetSteer.Platform.Windows;

namespace NetSteer.Tests.Platform;

public class StoredJsonTests
{
    [Fact]
    public void Stored_json_has_no_pipe_character_and_reads_back_the_same_item()
    {
        var item = new FirewallItem("NetSteer:a|b", @"C:\x.exe", Guid.NewGuid(), [IpPrefix.Parse("198.51.100.0/24")], "a|b");

        var text = StoredJson.Write(item);

        Assert.DoesNotContain("|", text, StringComparison.Ordinal);
        Assert.True(item.SameValueAs(JsonSerializer.Deserialize<FirewallItem>(text, ConfigSerializer.Options)!));
    }
}
