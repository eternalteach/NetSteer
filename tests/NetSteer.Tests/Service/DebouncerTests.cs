using NetSteer.Service;
using NetSteer.Tests.Support;

namespace NetSteer.Tests.Service;

public class DebouncerTests
{
    private readonly ManualTime _time = new(DateTimeOffset.UnixEpoch);

    [Fact]
    public void Several_signals_within_two_seconds_give_one_cycle()
    {
        var d = new Debouncer(TimeSpan.FromSeconds(2), _time);
        d.Signal();
        _time.Advance(TimeSpan.FromSeconds(1));
        d.Signal();
        Assert.False(d.TryTake());

        _time.Advance(TimeSpan.FromSeconds(1));
        Assert.True(d.TryTake());
        Assert.False(d.TryTake());
    }

    [Fact]
    public void Signals_caused_by_our_own_apply_are_ignored()
    {
        var d = new Debouncer(TimeSpan.FromSeconds(2), _time);
        using (d.BeginApply())
        {
            d.Signal();
        }

        _time.Advance(TimeSpan.FromSeconds(1));
        d.Signal(); // 적용 직후 늦게 온 알림
        _time.Advance(TimeSpan.FromSeconds(5));
        Assert.False(d.TryTake());

        d.Signal(); // 그 뒤의 진짜 변경
        _time.Advance(TimeSpan.FromSeconds(2));
        Assert.True(d.TryTake());
    }
}
