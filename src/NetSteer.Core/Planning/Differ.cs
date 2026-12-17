namespace NetSteer.Core.Planning;

public enum ChangeKind
{
    Add,
    Update,
    Remove,

    /// <summary>메트릭을 수동 값으로 고정.</summary>
    Set,

    /// <summary>NetSteer가 고정했던 메트릭을 자동 메트릭으로 되돌림.</summary>
    RestoreAutomatic,
}

/// <summary>Previous는 Update·Remove·Set일 때 지금 값(스냅샷에 기록할 값).</summary>
public sealed record Change(ChangeKind Kind, IPlanItem Item, IPlanItem? Previous);

public sealed record ChangeSet(IReadOnlyList<Change> Changes)
{
    public bool IsEmpty => Changes.Count == 0;
}

/// <summary>
/// 있어야 할 상태와 지금 상태(저널에 기록된, NetSteer가 만든 항목의 현재 값)의 차이를 끊김이 적은 순서로 낸다:
/// 새 경로 추가 → 메트릭 → 오래된 경로 삭제 → NRPT → 방화벽(설계 "적용 순서" 5).
/// </summary>
public static class Differ
{
    public static ChangeSet Diff(DesiredState desired, DesiredState current)
    {
        ArgumentNullException.ThrowIfNull(desired);
        ArgumentNullException.ThrowIfNull(current);
        var changes = new List<Change>();

        var routes = Compare(desired.Routes, current.Routes, (a, b) => a == b);
        changes.AddRange(routes.Where(c => c.Kind is ChangeKind.Add or ChangeKind.Update));

        foreach (var c in Compare(desired.Metrics, current.Metrics, (a, b) => a == b))
        {
            changes.Add(c.Kind == ChangeKind.Remove ? c with { Kind = ChangeKind.RestoreAutomatic } : c with { Kind = ChangeKind.Set });
        }

        changes.AddRange(routes.Where(c => c.Kind == ChangeKind.Remove));
        changes.AddRange(Ordered(Compare(desired.Nrpt, current.Nrpt, (a, b) => a.SameValueAs(b))));
        changes.AddRange(Ordered(Compare(desired.Firewall, current.Firewall, (a, b) => a.SameValueAs(b))));
        return new ChangeSet(changes);
    }

    private static IEnumerable<Change> Ordered(IReadOnlyList<Change> changes) =>
        changes.Where(c => c.Kind != ChangeKind.Remove).Concat(changes.Where(c => c.Kind == ChangeKind.Remove));

    private static List<Change> Compare<T>(IReadOnlyList<T> desired, IReadOnlyList<T> current, Func<T, T, bool> same)
        where T : IPlanItem
    {
        var now = current.GroupBy(i => i.Key, StringComparer.Ordinal).ToDictionary(g => g.Key, g => g.First(), StringComparer.Ordinal);
        var wanted = new HashSet<string>(StringComparer.Ordinal);
        var result = new List<Change>();
        foreach (var item in desired)
        {
            if (!wanted.Add(item.Key))
            {
                continue;
            }

            if (!now.TryGetValue(item.Key, out var existing))
            {
                result.Add(new Change(ChangeKind.Add, item, null));
            }
            else if (!same(item, existing))
            {
                result.Add(new Change(ChangeKind.Update, item, existing));
            }
        }

        result.AddRange(now.Values.Where(i => !wanted.Contains(i.Key)).Select(i => new Change(ChangeKind.Remove, i, i)));
        return result;
    }
}
