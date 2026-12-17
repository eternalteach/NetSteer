using System.Security.Cryptography;
using NetSteer.Contracts.Signing;
using NetSteer.Core.Configuration;
using System.Net;
using NetSteer.Platform;
using NetSteer.Service;
using NetSteer.Service.Pipe;
using NetSteer.Tests.Support;

namespace NetSteer.Tests.Service;

/// <summary>설정 프로그램이 쓰는 서비스 기능: 저장 전 미리보기, 저장 후 적용(확인 창, 실패 때 설정 파일 복원), 이력, 대표망 감시와 임시 전환.</summary>
public sealed class SettingsControlTests : IDisposable
{
    private const string Admin = @"PC\admin";

    private readonly string _root = Path.Combine(Path.GetTempPath(), "netsteer-tests", Guid.NewGuid().ToString("N"));
    private readonly string _share = Path.Combine(Path.GetTempPath(), "netsteer-tests", Guid.NewGuid().ToString("N"), "team-a.policy.json");
    private readonly ECDsa _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly EngineFixture _f = new();
    private readonly List<string> _log = [];

    public SettingsControlTests()
    {
        Directory.CreateDirectory(_root);
        Directory.CreateDirectory(Path.GetDirectoryName(_share)!);
    }

    public void Dispose()
    {
        _key.Dispose();
        _f.Dispose();
        foreach (var dir in new[] { _root, Path.GetDirectoryName(_share)! })
        {
            if (Directory.Exists(dir))
            {
                Directory.Delete(dir, recursive: true);
            }
        }
    }

    private ServiceFiles Files => new(_root);

    private ServiceLoop Loop() => new(Files, _f.Platform.Services(), _f.Time, location => new FilePolicySource(location), _log.Add);

    private static NetSteerConfig WithExtraRule(NetSteerConfig config, Rule rule) => config with { Rules = [.. config.Rules, rule] };

    private static Rule Rule(string name, string target, string? probe = null) =>
        new() { Name = name, Type = RuleType.Destination, Targets = [target], Action = RuleAction.Route, Use = "home", Probe = probe };

    private async Task<ServiceLoop> StartStandaloneAsync()
    {
        File.WriteAllText(Files.ConfigPath, ConfigSerializer.Serialize(EngineFixture.LabConfig()));
        var loop = Loop();
        await loop.StartAsync(CancellationToken.None);
        return loop;
    }

    private async Task<ServiceLoop> StartManagedAsync(PolicyLocks locks)
    {
        var pc = new NetSteerConfig { Management = new ManagementSettings { Mode = ManagementMode.Managed, Group = "team-a", PolicyUrl = _share } };
        File.WriteAllText(Files.ConfigPath, ConfigSerializer.Serialize(pc));
        Directory.CreateDirectory(Files.KeysDirectory);
        File.WriteAllText(Path.Combine(Files.KeysDirectory, "admin.pub"), Convert.ToBase64String(_key.ExportSubjectPublicKeyInfo()));
        File.WriteAllText(_share, EnvelopeSigner.Sign(new PolicyDocument { Group = "team-a", Version = 1, Locks = locks, Settings = EngineFixture.LabConfig() }, _key).ToJson());
        var loop = Loop();
        await loop.StartAsync(CancellationToken.None);
        return loop;
    }

    [Fact]
    public async Task Preview_of_unsaved_settings_shows_changes_and_writes_nothing()
    {
        using var loop = await StartStandaloneAsync();
        var before = File.ReadAllText(Files.ConfigPath);
        var writes = _f.Platform.Writes.Count;

        var result = await loop.PreviewCandidateAsync(new SettingsCandidate(WithExtraRule(EngineFixture.LabConfig(), Rule("장비", "10.40.0.0/16")), null), CancellationToken.None);

        Assert.Empty(result.Errors);
        Assert.Contains(result.Preview!.Changes.Changes, c => c.Item.Key.Contains("10.40.0.0/16", StringComparison.Ordinal));
        Assert.Equal(before, File.ReadAllText(Files.ConfigPath));
        Assert.Equal(writes, _f.Platform.Writes.Count);
    }

    [Fact]
    public async Task Kept_settings_are_saved_and_recorded_in_history()
    {
        using var loop = await StartStandaloneAsync();

        var applied = await loop.ApplyCandidateAsync(new SettingsCandidate(WithExtraRule(EngineFixture.LabConfig(), Rule("장비", "10.40.0.0/16")), null), Admin, CancellationToken.None);
        var kept = await loop.KeepAsync(applied.Cycle!.ApplyId!.Value, CancellationToken.None);

        Assert.Equal(CycleOutcome.AwaitingConfirm, applied.Cycle.Outcome);
        Assert.True(kept);
        Assert.Equal(2, Files.LoadConfig().Rules.Count);
        var entry = Assert.Single(loop.History());
        Assert.Equal(Admin, entry.User);
        Assert.Equal(2, loop.ReadHistory(entry.Id)!.Config!.Rules.Count);
    }

    [Fact]
    public async Task Expired_confirm_puts_the_previous_settings_file_back()
    {
        using var loop = await StartStandaloneAsync();
        var before = File.ReadAllText(Files.ConfigPath);
        await loop.ApplyCandidateAsync(new SettingsCandidate(WithExtraRule(EngineFixture.LabConfig(), Rule("장비", "10.40.0.0/16")), null), Admin, CancellationToken.None);

        _f.Time.Advance(TimeSpan.FromSeconds(31));
        await loop.TickAsync(CancellationToken.None);
        _f.Time.Advance(TimeSpan.FromMinutes(16)); // 다음 정기 재적용이 새 설정을 다시 넣지 않아야 한다
        await loop.TickAsync(CancellationToken.None);

        Assert.Equal(before, File.ReadAllText(Files.ConfigPath));
        Assert.Single(_f.Platform.RouteTable);
        Assert.Empty(loop.History());
    }

    [Fact]
    public async Task Failed_probe_puts_the_previous_settings_file_back()
    {
        using var loop = await StartStandaloneAsync();
        var before = File.ReadAllText(Files.ConfigPath);
        _f.Platform.ProbeResults["tcp://10.40.0.5:443"] = false;

        var applied = await loop.ApplyCandidateAsync(
            new SettingsCandidate(WithExtraRule(EngineFixture.LabConfig(), Rule("장비", "10.40.0.0/16", "tcp://10.40.0.5:443")), null), Admin, CancellationToken.None);

        Assert.Equal(CycleOutcome.RolledBack, applied.Cycle!.Outcome);
        Assert.Equal(before, File.ReadAllText(Files.ConfigPath));
    }

    [Fact]
    public async Task Revert_during_the_confirm_window_puts_the_previous_settings_file_back()
    {
        using var loop = await StartStandaloneAsync();
        var before = File.ReadAllText(Files.ConfigPath);
        await loop.ApplyCandidateAsync(new SettingsCandidate(WithExtraRule(EngineFixture.LabConfig(), Rule("장비", "10.40.0.0/16")), null), Admin, CancellationToken.None);

        Assert.True(await loop.RevertAsync(CancellationToken.None));
        Assert.Equal(before, File.ReadAllText(Files.ConfigPath));
    }

    [Fact]
    public async Task Invalid_settings_are_not_saved()
    {
        using var loop = await StartStandaloneAsync();
        var before = File.ReadAllText(Files.ConfigPath);
        var writes = _f.Platform.Writes.Count;
        var bad = EngineFixture.LabConfig() with { Rules = [new Rule { Name = "없는 망", Type = RuleType.Destination, Targets = ["10.40.0.0/16"], Use = "nowhere" }] };

        var applied = await loop.ApplyCandidateAsync(new SettingsCandidate(bad, null), Admin, CancellationToken.None);

        Assert.NotEmpty(applied.Errors);
        Assert.Null(applied.Cycle);
        Assert.Equal(before, File.ReadAllText(Files.ConfigPath));
        Assert.Equal(writes, _f.Platform.Writes.Count);
    }

    [Fact]
    public async Task Settings_that_break_a_guardrail_are_not_saved()
    {
        using var loop = await StartStandaloneAsync();
        var before = File.ReadAllText(Files.ConfigPath);
        var blockSvchost = new Rule { Name = "svchost 막기", Type = RuleType.App, Targets = [@"%SystemRoot%\System32\svchost.exe"], Action = RuleAction.Deny, Use = "wifi" };

        var applied = await loop.ApplyCandidateAsync(new SettingsCandidate(WithExtraRule(EngineFixture.LabConfig(), blockSvchost), null), Admin, CancellationToken.None);

        Assert.NotEmpty(applied.Errors);
        Assert.Equal(before, File.ReadAllText(Files.ConfigPath));
    }

    [Fact]
    public async Task Managed_pc_saves_only_the_local_layer()
    {
        using var loop = await StartManagedAsync(new PolicyLocks { AllowLocalRules = true });

        var config = await loop.ApplyCandidateAsync(new SettingsCandidate(EngineFixture.LabConfig(), null), Admin, CancellationToken.None);
        var local = await loop.ApplyCandidateAsync(new SettingsCandidate(null, new LocalLayer { Rules = [Rule("장비", "10.40.0.0/16")] }), Admin, CancellationToken.None);
        await loop.KeepAsync(local.Cycle!.ApplyId!.Value, CancellationToken.None);

        Assert.NotEmpty(config.Errors);
        Assert.Empty(local.Errors);
        Assert.Single(Files.LoadLocal().Rules);
        Assert.Equal(ManagementMode.Managed, Files.LoadConfig().Management!.Mode);
    }

    [Fact]
    public async Task Managed_pc_refuses_local_rules_when_the_policy_forbids_them_or_they_touch_policy_rules()
    {
        using var forbidden = await StartManagedAsync(new PolicyLocks { AllowLocalRules = false });
        var refused = await forbidden.ApplyCandidateAsync(new SettingsCandidate(null, new LocalLayer { Rules = [Rule("장비", "10.40.0.0/16")] }), Admin, CancellationToken.None);
        forbidden.Dispose();

        using var allowed = await StartManagedAsync(new PolicyLocks { AllowLocalRules = true });
        var touchesPolicy = await allowed.ApplyCandidateAsync(new SettingsCandidate(null, new LocalLayer { Rules = [Rule("실험실", "10.40.0.0/16")] }), Admin, CancellationToken.None);

        Assert.NotEmpty(refused.Errors);
        Assert.NotEmpty(touchesPolicy.Errors);
        Assert.False(File.Exists(Files.LocalPath));
    }

    [Fact]
    public async Task History_keeps_the_latest_twenty_entries()
    {
        using var loop = await StartStandaloneAsync();
        for (var i = 0; i < 22; i++)
        {
            var applied = await loop.ApplyCandidateAsync(
                new SettingsCandidate(WithExtraRule(EngineFixture.LabConfig(), Rule($"장비{i}", $"10.{40 + i}.0.0/16")), null), Admin, CancellationToken.None);
            await loop.KeepAsync(applied.Cycle!.ApplyId!.Value, CancellationToken.None);
            _f.Time.Advance(TimeSpan.FromSeconds(1));
        }

        var history = loop.History();

        Assert.Equal(20, history.Count);
        Assert.Equal("장비21", loop.ReadHistory(history[0].Id)!.Config!.Rules[^1].Name); // 최신이 먼저
        Assert.Equal("장비2", loop.ReadHistory(history[^1].Id)!.Config!.Rules[^1].Name);
    }

    [Fact]
    public async Task Settings_waiting_for_confirm_are_put_back_after_a_service_restart()
    {
        var before = string.Empty;
        using (var loop = await StartStandaloneAsync())
        {
            before = File.ReadAllText(Files.ConfigPath);
            await loop.ApplyCandidateAsync(new SettingsCandidate(WithExtraRule(EngineFixture.LabConfig(), Rule("장비", "10.40.0.0/16")), null), Admin, CancellationToken.None);
        }

        using var restarted = Loop();
        await restarted.StartAsync(CancellationToken.None);

        Assert.Equal(before, File.ReadAllText(Files.ConfigPath));
        Assert.Single(_f.Platform.RouteTable);
    }

    [Fact]
    public async Task Primary_is_reported_failing_after_the_configured_number_of_failed_checks_and_never_switched()
    {
        using var loop = await StartStandaloneAsync();
        _f.Platform.ProbeResults["tcp://1.1.1.1:443"] = false;
        var writes = _f.Platform.Writes.Count;

        for (var i = 0; i < 2; i++)
        {
            _f.Time.Advance(TimeSpan.FromSeconds(30));
            await loop.TickAsync(CancellationToken.None);
        }

        var afterTwo = loop.Health;
        _f.Time.Advance(TimeSpan.FromSeconds(30));
        await loop.TickAsync(CancellationToken.None);
        var afterThree = loop.Health;
        _f.Platform.ProbeResults["tcp://1.1.1.1:443"] = true;
        _f.Time.Advance(TimeSpan.FromSeconds(30));
        await loop.TickAsync(CancellationToken.None);

        Assert.False(afterTwo.Failing);
        Assert.Equal(2, afterTwo.ConsecutiveFailures);
        Assert.True(afterThree.Failing);
        Assert.False(loop.Health.Failing);
        Assert.Equal(writes, _f.Platform.Writes.Count);
        Assert.Equal("wifi", loop.Engine.LastResult!.Plan!.PrimaryNetworkId);
    }

    [Fact]
    public async Task Switching_primary_uses_the_next_network_until_cleared_without_touching_the_saved_order()
    {
        using var loop = await StartStandaloneAsync();
        var saved = File.ReadAllText(Files.ConfigPath);

        var switched = await loop.SwitchPrimaryAsync(CancellationToken.None);
        await loop.KeepAsync(switched.Cycle!.ApplyId!.Value, CancellationToken.None);
        _f.Time.Advance(TimeSpan.FromMinutes(16));
        await loop.TickAsync(CancellationToken.None);
        var during = loop.Engine.LastResult!.Plan!.PrimaryNetworkId;
        var cleared = await loop.ClearPrimaryOverrideAsync(CancellationToken.None);
        await loop.KeepAsync(cleared.Cycle!.ApplyId!.Value, CancellationToken.None);

        Assert.Null(switched.Error);
        Assert.Equal("home", during);
        Assert.Empty(loop.SkippedPrimaries);
        Assert.Equal("wifi", loop.Engine.LastResult!.Plan!.PrimaryNetworkId);
        Assert.Equal(saved, File.ReadAllText(Files.ConfigPath));
    }

    [Fact]
    public async Task Switch_that_is_not_kept_is_undone()
    {
        using var loop = await StartStandaloneAsync();

        await loop.SwitchPrimaryAsync(CancellationToken.None);
        _f.Time.Advance(TimeSpan.FromSeconds(31));
        await loop.TickAsync(CancellationToken.None);

        Assert.Empty(loop.SkippedPrimaries);
        Assert.Equal(CycleOutcome.RolledBack, loop.Engine.LastResult!.Outcome);
        Assert.Equal("wifi", (await loop.Engine.PreviewAsync(CancellationToken.None)).Plan.PrimaryNetworkId);
    }

    [Fact]
    public async Task Switch_is_refused_when_no_other_network_is_connected()
    {
        _f.Platform.Host = Hosts.Of(Hosts.Wifi(Ids.Wifi, "HOME-5G", "192.168.1.20/24", "192.168.1.1"));
        using var loop = await StartStandaloneAsync();

        var switched = await loop.SwitchPrimaryAsync(CancellationToken.None);

        Assert.NotNull(switched.Error);
        Assert.Empty(loop.SkippedPrimaries);
    }

    // 파이프로 오가는 경우

    private static readonly CallerIdentity PlainUser = new(@"PC\kim", IsElevatedAdmin: false, IsOperator: false);
    private static readonly CallerIdentity AdminCaller = new(Admin, IsElevatedAdmin: true, IsOperator: false);

    private PipeDispatcher Dispatcher(ServiceLoop loop) => new(loop.Engine, new Diagnostics(_f.Platform.Services()), _log.Add, control: loop);

    [Fact]
    public async Task Plain_user_cannot_save_settings_or_switch_primary_through_the_pipe()
    {
        using var loop = await StartStandaloneAsync();
        var pipe = Dispatcher(loop);
        var before = File.ReadAllText(Files.ConfigPath);

        var save = await pipe.HandleAsync(new PipeRequest(PipeRequestKind.ApplySettings) { Settings = WithExtraRule(EngineFixture.LabConfig(), Rule("장비", "10.40.0.0/16")) }, PlainUser, CancellationToken.None);
        var change = await pipe.HandleAsync(new PipeRequest(PipeRequestKind.SwitchPrimary), PlainUser, CancellationToken.None);
        var clear = await pipe.HandleAsync(new PipeRequest(PipeRequestKind.ClearPrimaryOverride), PlainUser, CancellationToken.None);

        Assert.False(save.Ok);
        Assert.False(change.Ok);
        Assert.False(clear.Ok);
        Assert.Equal(before, File.ReadAllText(Files.ConfigPath));
        Assert.Empty(loop.SkippedPrimaries);
        Assert.Equal(3, _log.Count(l => l.StartsWith("거부:", StringComparison.Ordinal)));
    }

    [Fact]
    public async Task Settings_saved_through_the_pipe_are_kept_and_listed_in_history()
    {
        using var loop = await StartStandaloneAsync();
        var pipe = Dispatcher(loop);

        var saved = await pipe.HandleAsync(new PipeRequest(PipeRequestKind.ApplySettings) { Settings = WithExtraRule(EngineFixture.LabConfig(), Rule("장비", "10.40.0.0/16")) }, AdminCaller, CancellationToken.None);
        var status = await pipe.HandleAsync(new PipeRequest(PipeRequestKind.Status), PlainUser, CancellationToken.None);
        var keep = await pipe.HandleAsync(new PipeRequest(PipeRequestKind.Keep) { ApplyId = saved.ApplyId }, AdminCaller, CancellationToken.None);
        var history = await pipe.HandleAsync(new PipeRequest(PipeRequestKind.ListHistory), PlainUser, CancellationToken.None);
        var record = await pipe.HandleAsync(new PipeRequest(PipeRequestKind.ReadHistory) { HistoryId = history.History[0].Id }, PlainUser, CancellationToken.None);
        var read = await pipe.HandleAsync(new PipeRequest(PipeRequestKind.ReadSettings), PlainUser, CancellationToken.None);

        Assert.True(saved.Ok, saved.Error);
        Assert.Equal(CycleOutcome.AwaitingConfirm, saved.Outcome);
        Assert.NotNull(status.Status!.ConfirmDeadline);
        Assert.True(keep.Ok, keep.Error);
        Assert.Equal(Admin, Assert.Single(history.History).User);
        Assert.Equal(2, record.HistoryRecord!.Config!.Rules.Count);
        Assert.Equal(2, read.Saved!.Config.Rules.Count);
        Assert.Equal(2, Files.LoadConfig().Rules.Count);
    }

    [Fact]
    public async Task Invalid_settings_through_the_pipe_come_back_with_the_reasons()
    {
        using var loop = await StartStandaloneAsync();
        var pipe = Dispatcher(loop);
        var broken = WithExtraRule(EngineFixture.LabConfig(), Rule("장비", "10.40.0.0/16") with { Use = "nowhere" });

        var preview = await pipe.HandleAsync(new PipeRequest(PipeRequestKind.PreviewSettings) { Settings = broken }, PlainUser, CancellationToken.None);
        var save = await pipe.HandleAsync(new PipeRequest(PipeRequestKind.ApplySettings) { Settings = broken }, AdminCaller, CancellationToken.None);

        Assert.False(preview.Ok);
        Assert.NotEmpty(preview.Issues);
        Assert.False(save.Ok);
        Assert.NotEmpty(save.Issues);
        Assert.Single(Files.LoadConfig().Rules);
    }

    [Fact]
    public async Task Preview_marks_changes_to_a_route_a_remote_session_is_using()
    {
        using var loop = await StartStandaloneAsync();
        var pipe = Dispatcher(loop);
        _f.Platform.RemotePeers.Add(IPAddress.Parse("10.40.1.2"));
        var config = WithExtraRule(WithExtraRule(EngineFixture.LabConfig(), Rule("장비", "10.40.0.0/16")), Rule("창고", "10.50.0.0/16"));

        var preview = await pipe.HandleAsync(new PipeRequest(PipeRequestKind.PreviewSettings) { Settings = config }, PlainUser, CancellationToken.None);

        Assert.True(preview.Ok, preview.Error);
        Assert.True(Assert.Single(preview.Changes, c => c.Rule == "장비").AffectsRemoteSession);
        Assert.False(Assert.Single(preview.Changes, c => c.Rule == "창고").AffectsRemoteSession);
        Assert.DoesNotContain(_f.Platform.Writes, w => w.Contains("10.40", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Route_test_resolves_a_domain_and_shows_the_real_route_and_connection()
    {
        using var loop = await StartStandaloneAsync();
        var pipe = Dispatcher(loop);
        _f.Platform.Dns["lab.example"] = [IPAddress.Parse("10.30.1.1")];
        _f.Platform.BestRoutes["10.30.1.1"] = new BestRoute(Ids.WiredGuid, IPAddress.Parse("192.168.0.1"), 35);
        _f.Platform.ProbeResults["tcp://10.30.1.1:22"] = false;

        var test = await pipe.HandleAsync(new PipeRequest(PipeRequestKind.RouteTest) { Address = "lab.example", Port = 22 }, PlainUser, CancellationToken.None);
        var unknown = await pipe.HandleAsync(new PipeRequest(PipeRequestKind.RouteTest) { Address = "nothing.example" }, PlainUser, CancellationToken.None);

        Assert.True(test.Ok, test.Error);
        Assert.Equal("home", test.RouteTest!.NetworkId);
        Assert.Equal("실험실", test.RouteTest.Rule);
        Assert.Equal([IPAddress.Parse("10.30.1.1")], test.RouteTest.Resolved);
        Assert.Equal(Ids.WiredGuid, test.RouteTest.Actual!.AdapterId);
        Assert.False(test.RouteTest.Connected);
        Assert.False(unknown.Ok);
        Assert.Contains("nothing.example", unknown.Error, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Status_shows_adapters_primary_health_and_a_temporary_switch()
    {
        using var loop = await StartStandaloneAsync();
        var pipe = Dispatcher(loop);

        var switched = await pipe.HandleAsync(new PipeRequest(PipeRequestKind.SwitchPrimary), AdminCaller, CancellationToken.None);
        var status = (await pipe.HandleAsync(new PipeRequest(PipeRequestKind.Status), PlainUser, CancellationToken.None)).Status!;

        Assert.True(switched.Ok, switched.Error);
        Assert.Equal(["wifi"], status.SkippedPrimaries);
        Assert.Equal("home", status.PrimaryNetworkId);
        Assert.Equal(2, status.Adapters.Count);
        Assert.Contains(status.Adapters, a => a.NetworkId == "wifi" && a.Adapter.Ssid == "HOME-5G");
        Assert.NotNull(status.Health);
        Assert.Null(status.Policy);
    }
}
