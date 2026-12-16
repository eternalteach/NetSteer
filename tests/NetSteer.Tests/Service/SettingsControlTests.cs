using System.Security.Cryptography;
using NetSteer.Contracts.Signing;
using NetSteer.Core.Configuration;
using NetSteer.Service;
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
}
