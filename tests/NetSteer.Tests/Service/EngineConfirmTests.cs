using NetSteer.Core.Configuration;
using NetSteer.Service;
using NetSteer.Tests.Support;

namespace NetSteer.Tests.Service;

public sealed class EngineConfirmTests : IDisposable
{
    private readonly EngineFixture _f = new();

    public void Dispose() => _f.Dispose();

    [Fact]
    public async Task Failed_rule_probe_rolls_back()
    {
        _f.Config = _f.Config with { Rules = [_f.Config.Rules[0] with { Probe = "tcp://10.30.0.5:443" }] };
        _f.Platform.ProbeResults["tcp://10.30.0.5:443"] = false;
        using var engine = _f.CreateEngine();

        var result = await engine.RunCycleAsync(CycleTrigger.Automatic, CancellationToken.None);

        Assert.Equal(CycleOutcome.RolledBack, result.Outcome);
        Assert.Contains("10.30.0.5", result.Reason, StringComparison.Ordinal);
        Assert.Empty(_f.Platform.RouteTable);
    }

    [Fact]
    public async Task Primary_probe_runs_only_when_metrics_change()
    {
        using var engine = _f.CreateEngine();
        await engine.RunCycleAsync(CycleTrigger.Automatic, CancellationToken.None);
        Assert.Equal(["tcp://1.1.1.1:443"], _f.Platform.Probed);
        _f.Platform.Probed.Clear();

        _f.Platform.RouteTable.Clear();
        await engine.RunCycleAsync(CycleTrigger.Automatic, CancellationToken.None);

        Assert.Empty(_f.Platform.Probed);
    }

    [Fact]
    public async Task User_apply_waits_for_keep_and_commits_on_confirm()
    {
        using var engine = _f.CreateEngine();

        var result = await engine.RunCycleAsync(CycleTrigger.User, CancellationToken.None);
        Assert.Equal(CycleOutcome.AwaitingConfirm, result.Outcome);
        Assert.Equal(JournalState.AwaitingConfirm, Journal.Open(_f.JournalPath).State);

        Assert.True(await engine.ConfirmAsync(result.ApplyId!.Value, CancellationToken.None));

        Assert.Equal(JournalState.Committed, Journal.Open(_f.JournalPath).State);
        Assert.Single(_f.Platform.RouteTable);
    }

    [Fact]
    public async Task User_apply_rolls_back_when_confirm_time_passes()
    {
        _f.Config = _f.Config with { Options = _f.Config.Options with { ConfirmSeconds = 30 } };
        using var engine = _f.CreateEngine();
        var result = await engine.RunCycleAsync(CycleTrigger.User, CancellationToken.None);

        _f.Time.Advance(TimeSpan.FromSeconds(29));
        Assert.False(await engine.ExpireConfirmAsync(CancellationToken.None));
        _f.Time.Advance(TimeSpan.FromSeconds(1));
        Assert.True(await engine.ExpireConfirmAsync(CancellationToken.None));

        Assert.Empty(_f.Platform.RouteTable);
        Assert.False(await engine.ConfirmAsync(result.ApplyId!.Value, CancellationToken.None));
        Assert.Equal(JournalState.RolledBack, Journal.Open(_f.JournalPath).State);
    }

    [Fact]
    public async Task Automatic_cycle_does_not_touch_anything_while_waiting_for_confirm()
    {
        using var engine = _f.CreateEngine();
        await engine.RunCycleAsync(CycleTrigger.User, CancellationToken.None);
        _f.Platform.Writes.Clear();
        _f.Platform.RouteTable.Clear();

        var result = await engine.RunCycleAsync(CycleTrigger.Automatic, CancellationToken.None);

        Assert.Equal(CycleOutcome.AwaitingConfirm, result.Outcome);
        Assert.Empty(_f.Platform.Writes);
    }

    [Fact]
    public async Task Restart_during_apply_rolls_back_from_the_journal_first()
    {
        // 첫 엔진이 적용 도중 죽은 것처럼: 경로 하나 넣고 저널이 Applying인 채로 남는다.
        _f.Platform.FailOn = w => w.StartsWith("metric", StringComparison.Ordinal);
        using (var first = _f.CreateEngine())
        {
            var journal = Journal.Open(_f.JournalPath);
            journal.Update(d => d with
            {
                State = JournalState.Applying,
                Undo = [new UndoStep(UndoKind.RemoveRoute) { Route = EngineFixture.LabRoute() }],
            });
            _f.Platform.Add(EngineFixture.LabRoute());
        }

        _f.Platform.FailOn = _ => false;
        using var engine = _f.CreateEngine();
        var recovered = await engine.RecoverAsync(CancellationToken.None);

        Assert.True(recovered);
        Assert.Empty(_f.Platform.RouteTable);
        Assert.Equal(JournalState.RolledBack, Journal.Open(_f.JournalPath).State);
    }
}
