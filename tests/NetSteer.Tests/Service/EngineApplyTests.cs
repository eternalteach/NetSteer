using NetSteer.Core.Configuration;
using NetSteer.Service;
using NetSteer.Tests.Support;

namespace NetSteer.Tests.Service;

public sealed class EngineApplyTests : IDisposable
{
    private readonly EngineFixture _f = new();

    public void Dispose() => _f.Dispose();

    [Fact]
    public async Task First_cycle_applies_routes_before_metrics_and_commits()
    {
        var engine = _f.CreateEngine();

        var result = await engine.RunCycleAsync(CycleTrigger.Automatic, CancellationToken.None);

        Assert.Equal(CycleOutcome.Committed, result.Outcome);
        Assert.Equal("route+ 10.30.0.0/16 " + Ids.Wired, _f.Platform.Writes[0]);
        Assert.Contains($"metric {Ids.Wifi} InterNetwork 5", _f.Platform.Writes);
        Assert.Contains($"metric {Ids.Wired} InterNetwork 110", _f.Platform.Writes);
        Assert.Equal(JournalState.Committed, Journal.Open(_f.JournalPath).State);
    }

    [Fact]
    public async Task Second_cycle_with_nothing_changed_writes_nothing()
    {
        var engine = _f.CreateEngine();
        await engine.RunCycleAsync(CycleTrigger.Automatic, CancellationToken.None);
        _f.Platform.Writes.Clear();

        var result = await engine.RunCycleAsync(CycleTrigger.Automatic, CancellationToken.None);

        Assert.Equal(CycleOutcome.NoChange, result.Outcome);
        Assert.Empty(_f.Platform.Writes);
    }

    [Fact]
    public async Task Failure_mid_apply_undoes_earlier_changes_in_reverse()
    {
        _f.Platform.FailOn = w => w == $"metric {Ids.Wifi} InterNetwork 5";
        var engine = _f.CreateEngine();

        var result = await engine.RunCycleAsync(CycleTrigger.Automatic, CancellationToken.None);

        Assert.Equal(CycleOutcome.RolledBack, result.Outcome);
        Assert.Contains("가짜 실패", result.Reason, StringComparison.Ordinal);
        Assert.Empty(_f.Platform.RouteTable);
        Assert.True(_f.Platform.Read(Ids.WiredGuid, System.Net.Sockets.AddressFamily.InterNetwork).Automatic);
        Assert.Equal($"metric-auto {Ids.Wired} InterNetwork", _f.Platform.Writes[^2]);
        Assert.Equal("route- 10.30.0.0/16 " + Ids.Wired, _f.Platform.Writes[^1]);
        Assert.Equal(JournalState.RolledBack, Journal.Open(_f.JournalPath).State);
    }

    [Fact]
    public async Task Metric_undo_restores_the_previous_manual_value()
    {
        _f.Platform.MetricTable[(Ids.WiredGuid, System.Net.Sockets.AddressFamily.InterNetwork)] = new(40, false);
        _f.Platform.FailOn = w => w.StartsWith("metric " + Ids.Wifi, StringComparison.Ordinal);
        var engine = _f.CreateEngine();

        await engine.RunCycleAsync(CycleTrigger.Automatic, CancellationToken.None);

        Assert.Equal(new NetSteer.Platform.InterfaceMetric(40, false), _f.Platform.Read(Ids.WiredGuid, System.Net.Sockets.AddressFamily.InterNetwork));
    }

    [Fact]
    public async Task Refused_plan_writes_nothing_and_reports_why()
    {
        _f.Config = _f.Config with
        {
            Networks = [_f.Config.Networks[0] with { Dns = [System.Net.IPAddress.Parse("10.0.0.53")] }, _f.Config.Networks[1]],
            Rules = [new() { Name = "전부", Type = RuleType.Destination, Targets = ["domain:."], Action = RuleAction.Route, Use = "home" }],
        };
        var engine = _f.CreateEngine();

        var result = await engine.RunCycleAsync(CycleTrigger.Automatic, CancellationToken.None);

        Assert.Equal(CycleOutcome.Refused, result.Outcome);
        Assert.Contains(result.Plan!.Refusals, i => i.Code == IssueCode.CatchAllNrpt);
        Assert.Empty(_f.Platform.Writes);
    }
}
