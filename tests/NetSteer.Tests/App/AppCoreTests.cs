using System.Net;
using NetSteer.App.Core;
using NetSteer.Contracts.Signing;
using NetSteer.Core.Addressing;
using NetSteer.Core.Configuration;
using NetSteer.Service;
using NetSteer.Service.Pipe;
using NetSteer.Tests.Support;

namespace NetSteer.Tests.App;

/// <summary>설정 프로그램의 화면 뒤 판단(입력 검사, 잠금, 미리보기, 확인 창, 트레이, 정책 편집, 수동 적용).</summary>
public sealed class AppCoreTests
{
    private static Rule Dest(string name, string target, string use = "home") =>
        new() { Name = name, Type = RuleType.Destination, Targets = [target], Action = RuleAction.Route, Use = use };

    [Theory]
    [InlineData("10.30.1.0/16", "10.30.0.0/16")]
    [InlineData("192.168.1.77/24", "192.168.1.0/24")]
    public void Rule_screen_refuses_a_cidr_with_host_bits_and_suggests_the_network(string input, string suggestion)
    {
        var error = RuleChecks.CheckTarget(RuleType.Destination, input);

        Assert.NotNull(error);
        Assert.Contains("호스트 비트", error, StringComparison.Ordinal);
        Assert.Contains(suggestion, error, StringComparison.Ordinal);
        Assert.Null(RuleChecks.CheckTarget(RuleType.Destination, suggestion));
        Assert.Null(RuleChecks.CheckTarget(RuleType.Destination, "domain:corp.example"));
        Assert.NotNull(RuleChecks.CheckTarget(RuleType.Destination, "domain:."));
        Assert.NotNull(RuleChecks.CheckTarget(RuleType.App, "notepad.exe"));
    }

    [Fact]
    public void Rule_screen_warns_about_overlapping_ranges_and_app_rules_that_win_over_a_range()
    {
        var messenger = new Rule { Name = "메신저", Type = RuleType.App, Targets = [@"C:\Apps\chat.exe"], Action = RuleAction.Route, Use = "wifi" };
        var rules = new[] { Dest("사내", "10.0.0.0/8"), Dest("실험실", "10.30.0.0/16", use: "wifi"), messenger };

        var conflicts = RuleChecks.Conflicts(rules);
        var withExcept = RuleChecks.Conflicts([Dest("사내", "10.0.0.0/8"), messenger with { Except = [IpPrefix.Parse("10.0.0.0/8")] }]);

        Assert.Contains(conflicts, c => c.A == "사내" && c.B == "실험실" && c.Message.Contains("10.30.0.0/16(실험실)", StringComparison.Ordinal));
        Assert.Contains(conflicts, c => c.A == "메신저" && c.B == "사내" && c.Message.Contains("예외 대역", StringComparison.Ordinal));
        Assert.DoesNotContain(conflicts, c => c.A == "메신저" && c.B == "실험실"); // 같은 망으로 보내므로 충돌 아님
        Assert.Empty(withExcept);
    }

    [Fact]
    public void Policy_rules_and_networks_are_locked_on_a_managed_pc()
    {
        var draft = ManagedDraft(allowLocalRules: true);
        var rules = new RulesViewModel(draft);
        var networks = new NetworksViewModel(draft);

        var editLocked = rules.Save(Dest("실험실", "10.31.0.0/16"), "실험실");
        var lockedMessage = rules.Message;
        var addLocal = rules.Save(Dest("내 장비", "10.40.0.0/16"), null);

        Assert.True(Assert.Single(draft.Rules, r => r.Rule.Name == "실험실").Locked);
        Assert.False(editLocked);
        Assert.Contains("회사 정책", lockedMessage, StringComparison.Ordinal);
        Assert.True(addLocal, rules.Message);
        Assert.All(draft.Networks, n => Assert.True(n.Locked));
        Assert.False(networks.Save(new NetworkProfile { Id = "x", Name = "x" }, null));
        var candidate = draft.Candidate();
        Assert.Null(candidate.Config);
        Assert.Equal(["내 장비"], candidate.Local!.Rules.Select(r => r.Name));
    }

    [Fact]
    public void Managed_pc_cannot_add_rules_when_the_policy_forbids_local_rules()
    {
        var draft = ManagedDraft(allowLocalRules: false);
        var rules = new RulesViewModel(draft);

        Assert.False(rules.CanAdd);
        Assert.False(rules.Save(Dest("내 장비", "10.40.0.0/16"), null));
    }

    [Fact]
    public void Network_made_from_a_connected_adapter_fills_range_gateway_and_ssid_and_is_marked_weak()
    {
        var wifi = Hosts.Wifi(Ids.Wifi, "CAFE-5G", "172.16.5.23/22", "172.16.4.1");
        var wired = Hosts.Wired(Ids.Wired, "192.168.0.5/24", "192.168.0.1");

        var network = NetworksViewModel.CreateFromAdapter(wifi, ["wifi"]);

        Assert.Equal("wifi-2", network.Id);
        Assert.Equal("CAFE-5G", network.Match.Ssid);
        Assert.Equal([IpPrefix.Parse("172.16.4.0/22")], network.Match.IpRange);
        Assert.Equal(IPAddress.Parse("172.16.4.1"), network.Match.Gateway);
        Assert.True(new NetworkRow(network, Locked: false).WeakIdentification);
        Assert.Equal([wifi], NetworksViewModel.MatchingAdapters(network, [wifi, wired]));
    }

    [Fact]
    public async Task Preview_marks_changes_a_remote_session_is_using_and_apply_opens_the_confirm_window()
    {
        using var h = await ServiceHarness.StartAsync();
        h.F.Platform.RemotePeers.Add(IPAddress.Parse("10.40.1.2"));
        var client = h.Client();
        var draft = await LoadDraftAsync(client);
        new RulesViewModel(draft).Save(Dest("장비", "10.40.0.0/16"), null);
        var countdown = new ConfirmCountdown(client, h.F.Time);
        var preview = new PreviewViewModel(client, draft, countdown);

        await preview.PreviewAsync(CancellationToken.None);
        var remote = preview.RemoteSessionChanges;
        await preview.ApplyAsync(CancellationToken.None);

        Assert.True(preview.Connected);
        Assert.Equal("장비", Assert.Single(remote).Rule);
        Assert.Equal(ConfirmState.Waiting, countdown.State);
        Assert.InRange(countdown.SecondsLeft, 29, 30);
        Assert.Equal(2, h.Files.LoadConfig().Rules.Count); // 저장 후 적용: 파일은 새 것이고, [유지] 전이라 이력은 아직 없다
        Assert.Empty(h.Loop.History());
    }

    [Fact]
    public async Task Confirm_window_counts_down_to_the_service_deadline_and_keep_saves()
    {
        using var h = await ServiceHarness.StartAsync();
        var client = h.Client();
        var draft = await LoadDraftAsync(client);
        new RulesViewModel(draft).Save(Dest("장비", "10.40.0.0/16"), null);
        var countdown = new ConfirmCountdown(client, h.F.Time);
        await new PreviewViewModel(client, draft, countdown).ApplyAsync(CancellationToken.None);

        h.F.Time.Advance(TimeSpan.FromSeconds(12));
        countdown.Tick();
        var left = countdown.SecondsLeft;
        await countdown.KeepAsync(CancellationToken.None);

        Assert.InRange(left, 17, 18);
        Assert.Equal(ConfirmState.Kept, countdown.State);
        Assert.Equal(2, h.Files.LoadConfig().Rules.Count);
        Assert.Single(h.Loop.History());
    }

    [Fact]
    public async Task Confirm_window_closes_after_the_deadline_and_says_it_was_restored()
    {
        using var h = await ServiceHarness.StartAsync();
        var client = h.Client();
        var draft = await LoadDraftAsync(client);
        new RulesViewModel(draft).Save(Dest("장비", "10.40.0.0/16"), null);
        var countdown = new ConfirmCountdown(client, h.F.Time);
        await new PreviewViewModel(client, draft, countdown).ApplyAsync(CancellationToken.None);

        h.F.Time.Advance(TimeSpan.FromSeconds(31));
        countdown.Tick();
        await h.Loop.TickAsync(CancellationToken.None);
        await countdown.KeepAsync(CancellationToken.None);

        Assert.Equal(ConfirmState.Expired, countdown.State);
        Assert.False(countdown.IsOpen);
        Assert.Contains("되돌렸습니다", countdown.Message, StringComparison.Ordinal);
        Assert.Single(h.Files.LoadConfig().Rules);
    }

    [Fact]
    public async Task Plain_user_sees_the_refusal_instead_of_a_confirm_window()
    {
        using var h = await ServiceHarness.StartAsync();
        var client = h.Client(admin: false);
        var draft = await LoadDraftAsync(client);
        new RulesViewModel(draft).Save(Dest("장비", "10.40.0.0/16"), null);
        var countdown = new ConfirmCountdown(client, h.F.Time);
        var preview = new PreviewViewModel(client, draft, countdown);

        await preview.ApplyAsync(CancellationToken.None);

        Assert.Equal(ConfirmState.Idle, countdown.State);
        Assert.Contains("관리자 권한", preview.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task History_entry_can_be_previewed_and_applied_again()
    {
        using var h = await ServiceHarness.StartAsync();
        var client = h.Client();
        var draft = await LoadDraftAsync(client);
        new RulesViewModel(draft).Save(Dest("장비", "10.40.0.0/16"), null);
        var countdown = new ConfirmCountdown(client, h.F.Time);
        var preview = new PreviewViewModel(client, draft, countdown);
        await preview.ApplyAsync(CancellationToken.None);
        await countdown.KeepAsync(CancellationToken.None);
        h.F.Time.Advance(TimeSpan.FromMinutes(1));
        new RulesViewModel(draft).Remove("장비");
        await preview.ApplyAsync(CancellationToken.None);
        await countdown.KeepAsync(CancellationToken.None);

        await preview.LoadHistoryAsync(CancellationToken.None);
        await preview.PreviewHistoryAsync(preview.History[1].Id, CancellationToken.None);

        Assert.Equal(2, preview.History.Count);
        Assert.True(preview.History[0].At > preview.History[1].At); // 최신이 먼저
        Assert.Contains(preview.Changes, c => c.Rule == "장비");
        Assert.True(preview.CanApply);
    }

    [Fact]
    public async Task Screens_do_not_hang_when_the_service_is_not_running()
    {
        var down = new DownClient();
        var dashboard = new DashboardViewModel(down);
        var diagnostics = new DiagnosticsViewModel(down);
        var tray = new TrayState();

        await dashboard.RefreshAsync(CancellationToken.None);
        await diagnostics.RunAsync(CancellationToken.None);
        var notes = tray.Update(null);

        Assert.False(dashboard.Connected);
        Assert.Contains("서비스에 연결할 수 없습니다", dashboard.Message, StringComparison.Ordinal);
        Assert.Empty(dashboard.Cards);
        Assert.False(diagnostics.Connected);
        Assert.Equal(TrayIcon.Disconnected, tray.Icon);
        Assert.Single(notes);
        Assert.Empty(tray.Update(null));
    }

    [Fact]
    public void Tray_alerts_only_when_something_changes_and_offers_switching_on_primary_failure()
    {
        var tray = new TrayState();
        var warning = Issue.Warning(IssueCode.RemoteSessionProtected, "실험실", "원격 접속 경로를 건너뜀");
        var ok = Status() with { };
        var failing = Status() with { Health = new PrimaryHealthState("wifi", 3, true, DateTimeOffset.UnixEpoch) };
        var warned = failing with { Warnings = [warning] };

        var first = tray.Update(ok);
        var down = tray.Update(failing);
        var same = tray.Update(failing);
        var newWarning = tray.Update(warned);
        var repeat = tray.Update(warned);

        Assert.Empty(first);
        Assert.Equal(TrayAction.SwitchPrimary, Assert.Single(down).Action);
        Assert.Empty(same);
        Assert.Contains("원격 접속", Assert.Single(newWarning).Text, StringComparison.Ordinal);
        Assert.Empty(repeat);
        Assert.Equal(TrayIcon.Warning, tray.Icon);
    }

    [Fact]
    public void Tray_alerts_when_the_service_rolled_back_by_itself()
    {
        var tray = new TrayState();
        tray.Update(Status());

        var notes = tray.Update(Status() with { LastOutcome = CycleOutcome.RolledBack, LastReason = "확인 시간이 지나 되돌림" });

        Assert.Equal("확인 시간이 지나 되돌림", Assert.Single(notes).Text);
    }

    [Fact]
    public async Task Dashboard_and_route_test_show_adapters_primary_and_real_route()
    {
        using var h = await ServiceHarness.StartAsync();
        h.F.Platform.BestRoutes["10.30.1.1"] = new NetSteer.Platform.BestRoute(Ids.WifiGuid, IPAddress.Parse("192.168.1.1"), 60);
        var dashboard = new DashboardViewModel(h.Client(admin: false));
        var route = new RouteTestViewModel(h.Client(admin: false));

        await dashboard.RefreshAsync(CancellationToken.None);
        await route.RunAsync("10.30.1.1", null, CancellationToken.None);

        Assert.Equal("wifi", dashboard.Primary);
        Assert.Equal(2, dashboard.Cards.Count);
        Assert.True(Assert.Single(dashboard.Cards, c => c.NetworkId == "wifi").IsPrimary);
        Assert.Equal("home", route.Result!.NetworkId);
        Assert.True(route.Mismatch);
        Assert.Contains("다른 어댑터", route.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Policy_edit_raises_the_version_above_the_signed_copy_and_puts_group_and_locks_in_the_body()
    {
        using var keys = new SoftwareKeyStore();
        var info = keys.Create("admin");
        using var key = keys.Open("admin");
        var v3 = EnvelopeSigner.Sign(new PolicyDocument { Group = "team-a", Version = 3, Settings = EngineFixture.LabConfig() }, key);

        var session = PolicyEditSession.Open(v3.ToJson());
        session.Locks = new PolicyLocks { AllowLocalRules = true };
        new RulesViewModel(session.Draft).Save(Dest("장비", "10.40.0.0/16"), null);
        var summary = session.Summary();
        var (signed, errors) = session.Sign(keys, "admin");

        Assert.Equal(4, session.Version);
        Assert.Empty(errors);
        Assert.Contains("규칙 추가: 장비", summary);
        Assert.Contains("로컬 규칙 허용: 아니오 → 예", summary);
        var accepted = SignatureVerifier.VerifyPolicy(signed!, new TrustedKeys([TrustedKey.FromSpki(info.PublicKeySpki)], []), "team-a", currentVersion: 3);
        Assert.True(accepted.Ok);
        Assert.True(accepted.Value!.Locks.AllowLocalRules);
        Assert.Equal(2, accepted.Value.Settings.Rules.Count);
    }

    [Fact]
    public async Task Manual_apply_refuses_while_the_service_runs()
    {
        using var f = new EngineFixture();
        using var host = new ManualApplyHost(f.Platform.Services(), TempFolder(), f.Time, serviceRunning: () => true);

        var result = await host.ApplyAsync(EngineFixture.LabConfig(), CancellationToken.None);

        Assert.Equal(ManualApplyHost.ServiceRunningMessage, result.Error);
        Assert.Empty(f.Platform.Writes);
    }

    [Fact]
    public async Task Manual_apply_leaves_out_app_rules_and_goes_through_the_confirm_window()
    {
        using var f = new EngineFixture();
        using var host = new ManualApplyHost(f.Platform.Services(), TempFolder(), f.Time, serviceRunning: () => false);
        var config = EngineFixture.LabConfig() with
        {
            Rules = [.. EngineFixture.LabConfig().Rules, new Rule { Name = "메신저", Type = RuleType.App, Targets = [@"C:\Apps\chat.exe"], Action = RuleAction.Route, Use = "wifi" }],
        };

        var result = await host.ApplyAsync(config, CancellationToken.None);
        var routes = f.Platform.RouteTable.Count;
        f.Time.Advance(TimeSpan.FromSeconds(31));
        var expired = await host.ExpireAsync(CancellationToken.None);

        Assert.Null(result.Error);
        Assert.Equal(["메신저"], result.SkippedAppRules);
        Assert.Equal(CycleOutcome.AwaitingConfirm, result.Cycle!.Outcome);
        Assert.DoesNotContain(f.Platform.Writes, w => w.Contains("firewall", StringComparison.OrdinalIgnoreCase) && w.Contains("chat", StringComparison.OrdinalIgnoreCase));
        Assert.Equal(1, routes);
        Assert.True(expired);
        Assert.Empty(f.Platform.RouteTable);
    }

    private static string TempFolder() => Path.Combine(Path.GetTempPath(), "netsteer-tests", Guid.NewGuid().ToString("N"), "manual");

    private static async Task<SettingsDraft> LoadDraftAsync(INetSteerClient client)
    {
        var draft = new SettingsDraft();
        draft.Load(await client.SendAsync(new PipeRequest(PipeRequestKind.ReadSettings), CancellationToken.None));
        return draft;
    }

    private static SettingsDraft ManagedDraft(bool allowLocalRules)
    {
        var pc = new NetSteerConfig { Management = new ManagementSettings { Mode = ManagementMode.Managed, Group = "team-a", PolicyUrl = @"\\server\share\team-a.json" } };
        var draft = new SettingsDraft();
        draft.Load(new PipeResponse(true)
        {
            Settings = EngineFixture.LabConfig() with { Management = pc.Management },
            Saved = new SavedSettings(pc, new LocalLayer(), new PolicyLocks { AllowLocalRules = allowLocalRules }),
            LockedRules = ["실험실"],
        });
        return draft;
    }

    private static PipeStatus Status() =>
        new(JournalState.Idle, false, CycleOutcome.Committed, null, null, "wifi", false, [], []);
}
