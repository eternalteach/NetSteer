using System.Net;
using NetSteer.App.Core;
using NetSteer.Core.Configuration;
using NetSteer.Service;
using NetSteer.Tests.Support;

namespace NetSteer.Tests.App;

/// <summary>창이 묶는 편집 폼과 화면 묶음(설정 창, 수동 적용 창, 정책 편집 창).</summary>
public sealed class AppShellTests
{
    [Fact]
    public void Rule_form_builds_a_rule_from_lines_and_reports_every_problem()
    {
        var form = new RuleEditor { Name = "실험실", Targets = "10.30.0.0/16\r\ndomain:lab.example", Use = "home" };
        var bad = new RuleEditor { Name = "", Targets = "10.30.1.0/16", Use = "nowhere", Except = "abc" };

        var rule = form.Build(["home", "wifi"]);
        var none = bad.Build(["home"]);

        Assert.Equal(["10.30.0.0/16", "domain:lab.example"], rule!.Targets);
        Assert.Null(none);
        Assert.Equal(4, bad.Errors.Count);
        Assert.Contains(bad.Errors, e => e.Contains("10.30.0.0/16", StringComparison.Ordinal));
    }

    [Fact]
    public void Network_form_shows_which_connected_adapter_matches_while_typing()
    {
        var wifi = Hosts.Wifi(Ids.Wifi, "HOME-5G", "192.168.1.20/24", "192.168.1.1");
        var wired = Hosts.Wired(Ids.Wired, "192.168.0.5/24", "192.168.0.1");
        var form = new NetworkEditor { Adapters = [wifi, wired] };

        form.Id = "lab";
        form.Name = "실험실";
        form.IpRanges = "192.168.0.0/24";
        var first = form.Matching;
        form.IpRanges = "192.168.1.0/24";
        var second = form.Matching;
        form.Gateway = "not an ip";

        Assert.Equal([wired], first);
        Assert.Equal([wifi], second);
        Assert.True(form.WeakIdentification);
        Assert.Null(form.Build());
        Assert.Single(form.Errors);
    }

    [Fact]
    public async Task Main_window_loads_saved_settings_and_adapters_and_adds_a_network_from_an_adapter()
    {
        using var h = await ServiceHarness.StartAsync();
        var main = new MainViewModel(h.Client(), h.F.Time);

        await main.LoadAsync(CancellationToken.None);
        main.NetworkFromAdapter(main.Networks.Adapters.Single(a => a.Ssid == "HOME-5G"));
        main.NetworkEditor.Name = "집 Wi-Fi 2";
        var saved = main.SaveNetwork();

        Assert.True(saved, string.Join(" / ", main.NetworkEditor.Errors) + main.Networks.Message);
        Assert.Contains("wifi-2", main.NetworkIds);
        Assert.NotEmpty(main.NetworkEditor.Matching);
        Assert.True(main.Draft.Dirty);
    }

    [Fact]
    public async Task Tray_switch_and_return_go_to_the_service()
    {
        using var h = await ServiceHarness.StartAsync();
        var main = new MainViewModel(h.Client(), h.F.Time);
        await main.PollAsync(CancellationToken.None);

        await main.RunTrayActionAsync(TrayAction.SwitchPrimary, CancellationToken.None);
        var confirm = main.Countdown.State;
        await main.Countdown.KeepAsync(CancellationToken.None);
        await main.PollAsync(CancellationToken.None);
        var switched = main.Tray.PrimaryOverridden;
        await main.RunTrayActionAsync(TrayAction.ClearPrimaryOverride, CancellationToken.None);
        await main.Countdown.KeepAsync(CancellationToken.None);
        await main.PollAsync(CancellationToken.None);

        Assert.Equal(ConfirmState.Waiting, confirm);
        Assert.True(switched, main.Message);
        Assert.False(main.Tray.PrimaryOverridden);
    }

    [Fact]
    public async Task Manual_apply_window_reverts_by_itself_when_nobody_presses_keep()
    {
        using var f = new EngineFixture();
        var folder = Path.Combine(Path.GetTempPath(), "netsteer-tests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);
        var file = Path.Combine(folder, "config.json");
        File.WriteAllText(file, ConfigSerializer.Serialize(EngineFixture.LabConfig()));
        using var host = new ManualApplyHost(f.Platform.Services(), Path.Combine(folder, "manual"), f.Time, () => false);
        var window = new ManualApplyViewModel(host, f.Time);

        Assert.True(window.Load(file));
        await window.ApplyAsync(CancellationToken.None);
        var waiting = window.IsWaiting;
        f.Time.Advance(TimeSpan.FromSeconds(31));
        await window.TickAsync(CancellationToken.None);

        Assert.True(waiting);
        Assert.Equal(ConfirmState.Expired, window.State);
        Assert.Empty(f.Platform.RouteTable);
    }

    [Fact]
    public void Manual_apply_window_refuses_a_file_with_errors()
    {
        var file = Path.Combine(Path.GetTempPath(), "netsteer-tests", Guid.NewGuid().ToString("N") + ".json");
        Directory.CreateDirectory(Path.GetDirectoryName(file)!);
        File.WriteAllText(file, ConfigSerializer.Serialize(new NetSteerConfig { Rules = [new Rule { Name = "x", Targets = ["10.0.0.0/8"], Use = "nowhere" }] }));
        using var f = new EngineFixture();
        using var host = new ManualApplyHost(f.Platform.Services(), Path.GetTempPath(), f.Time, () => false);

        var window = new ManualApplyViewModel(host, f.Time);

        Assert.False(window.Load(file));
        Assert.Contains("오류", window.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Policy_window_signs_with_the_named_key_and_shows_the_summary()
    {
        using var keys = new SoftwareKeyStore();
        keys.Create("admin");
        var window = new PolicyEditViewModel(keys, PolicyEditSession.New("team-a"));
        window.NetworkEditor.Load(new NetworkProfile { Id = "office", Name = "사내", Match = new NetworkMatch { Gateway = IPAddress.Parse("10.0.0.1"), GatewayMac = "00-11-22-33-44-55", Trust = MatchTrust.GatewayMac } });
        window.SaveNetwork();
        window.RuleEditor.Load(new Rule { Name = "사내", Targets = ["10.0.0.0/8"], Use = "office" });
        window.SaveRule();
        window.AllowLocalRules = true;

        var unnamed = window.Sign();
        window.KeyName = "admin";
        var signed = window.Sign();

        Assert.Null(unnamed);
        Assert.NotNull(signed);
        Assert.Contains("새 정책: 그룹 team-a, 버전 1, 네트워크 1개, 규칙 1개", window.Summary);
        Assert.Contains("로컬 규칙 허용: 아니오 → 예", window.Summary);
        Assert.True(SigningRequests(signed!).Locks.AllowLocalRules);
    }

    private static NetSteer.Contracts.Signing.PolicyDocument SigningRequests(string json) =>
        NetSteer.Contracts.Signing.SigningRequests.ReadPolicy(json);
}
