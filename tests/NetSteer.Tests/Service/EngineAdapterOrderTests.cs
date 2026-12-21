using System.Net.Sockets;
using NetSteer.Core;
using NetSteer.Core.Host;
using NetSteer.Core.Planning;
using NetSteer.Service;
using NetSteer.Tests.Support;

namespace NetSteer.Tests.Service;

/// <summary>2단계 기능 나: 적용 뒤 Windows 어댑터 목록 순서를 점검하고, 모르는 어댑터의 메트릭도 복원한다.</summary>
public sealed class EngineAdapterOrderTests : IDisposable
{
    private static readonly Guid VEthernet = Guid.Parse("aaaaaaaa-0000-0000-0000-0000000000e1");

    private readonly EngineFixture _f = new();

    public void Dispose() => _f.Dispose();

    private static AdapterState HyperV() =>
        Hosts.Wired(VEthernet.ToString(), "172.30.0.1/20", "172.30.0.254", mac: "00-15-5D-00-00-01", description: "Hyper-V Virtual Ethernet Adapter", metric: 15)
            with { Luid = 9, Gateways = [] };

    [Fact]
    public async Task Windows_listing_adapters_in_another_order_is_warned_without_rolling_back()
    {
        // 고정 Windows는 유선을 Wi-Fi보다 먼저 돌려주지만 대표망은 Wi-Fi다.
        var engine = _f.CreateEngine();

        var result = await engine.RunCycleAsync(CycleTrigger.Automatic, CancellationToken.None);

        Assert.Equal(CycleOutcome.Committed, result.Outcome);
        Assert.Contains(result.Warnings, w => w.Code == IssueCode.AdapterOrderMismatch);
    }

    [Fact]
    public async Task Matching_order_gives_no_warning()
    {
        _f.Platform.Host = _f.Platform.Host with { Adapters = [.. _f.Platform.Host.Adapters.Reverse()] };   // Wi-Fi, 유선
        var engine = _f.CreateEngine();

        var result = await engine.RunCycleAsync(CycleTrigger.Automatic, CancellationToken.None);

        Assert.Equal(CycleOutcome.Committed, result.Outcome);
        Assert.DoesNotContain(result.Warnings, w => w.Code == IssueCode.AdapterOrderMismatch);
    }

    [Fact]
    public async Task Order_is_not_checked_when_no_metric_changed()
    {
        _f.Platform.Host = _f.Platform.Host with { Adapters = [.. _f.Platform.Host.Adapters.Reverse()] };
        var engine = _f.CreateEngine();
        await engine.RunCycleAsync(CycleTrigger.Automatic, CancellationToken.None);
        _f.Platform.Host = _f.Platform.Host with { Adapters = [.. _f.Platform.Host.Adapters.Reverse()] };   // 이제 어긋남

        var result = await engine.RunCycleAsync(CycleTrigger.Automatic, CancellationToken.None);

        Assert.Equal(CycleOutcome.NoChange, result.Outcome);
        Assert.DoesNotContain(result.Warnings, w => w.Code == IssueCode.AdapterOrderMismatch);
    }

    [Fact]
    public async Task Unmanaged_adapter_metric_is_pinned_last_and_restored_by_reset()
    {
        _f.Platform.Host = _f.Platform.Host with { Adapters = [.. _f.Platform.Host.Adapters, HyperV()] };
        var engine = _f.CreateEngine();

        await engine.RunCycleAsync(CycleTrigger.Automatic, CancellationToken.None);
        Assert.Equal(new NetSteer.Platform.InterfaceMetric(Planner.UnmanagedMetric, false), _f.Platform.Read(VEthernet, AddressFamily.InterNetwork));

        await engine.ResetToDefaultsAsync(CancellationToken.None);

        Assert.True(_f.Platform.Read(VEthernet, AddressFamily.InterNetwork).Automatic);
    }
}
