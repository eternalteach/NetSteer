using NetSteer.App.Core;
using NetSteer.Core.Configuration;
using NetSteer.Tests.Support;

namespace NetSteer.Tests.App;

/// <summary>2단계 화면: "지정 대역만 쓰기"와 Windows 어댑터 순서 표시.</summary>
public class AppRangesOnlyTests
{
    [Fact]
    public void Network_editor_keeps_ranges_only()
    {
        var editor = new NetworkEditor();
        editor.Load(new NetworkProfile { Id = "wifi", Name = "Wi-Fi", Kind = NetworkKind.Wifi, RangesOnly = true });

        Assert.True(editor.RangesOnly);
        Assert.True(editor.Build()!.RangesOnly);

        editor.RangesOnly = false;
        Assert.False(editor.Build()!.RangesOnly);
    }

    [Fact]
    public void Primary_screen_lists_ranges_only_networks_as_left_out()
    {
        var draft = new SettingsDraft();
        var config = Configs.Example();
        draft.LoadConfig(config with
        {
            Networks = [.. config.Networks.Select(n => n.Id == "wifi" ? n with { RangesOnly = true } : n)],
        });
        var primary = new PrimaryViewModel(draft);

        Assert.Equal(["wifi"], primary.RangesOnly);
        Assert.Equal(["corp", "tether"], primary.EffectiveOrder);
    }

    [Fact]
    public async Task Dashboard_cards_show_their_place_in_the_windows_adapter_list()
    {
        using var h = await ServiceHarness.StartAsync();
        var dashboard = new DashboardViewModel(h.Client(admin: false));

        await dashboard.RefreshAsync(CancellationToken.None);

        Assert.Equal([1, 2], dashboard.Cards.Select(c => c.Order));
    }
}
