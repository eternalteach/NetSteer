namespace NetSteer.Service;

/// <summary>
/// 변경 알림 묶음. 첫 알림부터 창(2초)이 지나면 한 번만 돈다. 자기 적용 중과 그 직후 창 안에 온 알림은
/// 자기가 만든 변경이라 버린다(설계 "자동 재적용").
/// </summary>
public sealed class Debouncer(TimeSpan window, TimeProvider time)
{
    private readonly Lock _lock = new();
    private DateTimeOffset? _due;
    private DateTimeOffset _ignoreUntil = DateTimeOffset.MinValue;
    private int _applying;

    public void Signal()
    {
        lock (_lock)
        {
            var now = time.GetUtcNow();
            if (_applying > 0 || now < _ignoreUntil)
            {
                return;
            }

            _due ??= now + window;
        }
    }

    public bool TryTake()
    {
        lock (_lock)
        {
            if (_due is { } due && time.GetUtcNow() >= due)
            {
                _due = null;
                return true;
            }

            return false;
        }
    }

    public IDisposable BeginApply()
    {
        lock (_lock)
        {
            _applying++;
        }

        return new ApplyScope(this);
    }

    private void EndApply()
    {
        lock (_lock)
        {
            _applying--;
            _ignoreUntil = time.GetUtcNow() + window;
        }
    }

    private sealed class ApplyScope(Debouncer owner) : IDisposable
    {
        private int _done;

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _done, 1) == 0)
            {
                owner.EndApply();
            }
        }
    }
}
