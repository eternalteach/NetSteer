using NetSteer.Contracts.Agent;
using NetSteer.Server.Admin;

namespace NetSteer.Server.Web;

public enum DeviceSort
{
    Name,
    Group,
    LastSeen,
    PolicyVersion,
    Primary,
    Result,
    Driver,
}

/// <summary>PC 목록 거르기. null인 조건은 보지 않는다.</summary>
public sealed record DeviceFilter
{
    public string? Group { get; init; }

    /// <summary>PC 이름이나 id 일부.</summary>
    public string? Text { get; init; }

    /// <summary>true면 최근 5분 안에 접속한 PC, false면 그렇지 않은 PC.</summary>
    public bool? Online { get; init; }

    /// <summary>true면 오류·충돌·보고 이상이 있는 PC, false면 정상인 PC.</summary>
    public bool? Problem { get; init; }

    public long? PolicyVersion { get; init; }

    public string? Primary { get; init; }

    public DriverState? Driver { get; init; }
}

/// <summary>PC 목록 화면 뒤 판단(설계 "PC 목록": 그룹, 마지막 접속, 정책 버전, 대표망, 적용 결과, 드라이버 상태로 거르기와 정렬).</summary>
public static class DeviceList
{
    public static IReadOnlyList<DeviceRow> Apply(IEnumerable<DeviceRow> rows, DeviceFilter filter, DeviceSort sort, bool descending, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(rows);
        ArgumentNullException.ThrowIfNull(filter);
        var text = filter.Text?.Trim();
        var filtered = rows.Where(r =>
            (string.IsNullOrEmpty(filter.Group) || r.Device.GroupId == filter.Group)
            && (string.IsNullOrEmpty(text)
                || r.Device.Name.Contains(text, StringComparison.OrdinalIgnoreCase)
                || r.Device.Id.ToString("D").Contains(text, StringComparison.OrdinalIgnoreCase))
            && (filter.Online is not { } online || r.Online(now) == online)
            && (filter.Problem is not { } problem || r.HasProblem == problem)
            && (filter.PolicyVersion is not { } version || r.Device.PolicyVersion == version)
            && (string.IsNullOrEmpty(filter.Primary) || string.Equals(r.Report?.PrimaryNetworkId, filter.Primary, StringComparison.Ordinal))
            && (filter.Driver is not { } driver || r.Report?.DriverState == driver));

        // 같은 값이면 이름순으로 둔다(정렬 방향과 무관하게).
        IOrderedEnumerable<DeviceRow> ordered = sort switch
        {
            DeviceSort.Group => By(filtered, r => r.Device.GroupId, descending),
            DeviceSort.LastSeen => By(filtered, r => r.Device.LastSeenAt ?? DateTimeOffset.MinValue, descending),
            DeviceSort.PolicyVersion => By(filtered, r => r.Device.PolicyVersion, descending),
            DeviceSort.Primary => By(filtered, r => r.Report?.PrimaryNetworkId ?? string.Empty, descending),
            DeviceSort.Result => By(filtered, Severity, descending),
            DeviceSort.Driver => By(filtered, r => r.Report is null ? -1 : (int)r.Report.DriverState, descending),
            _ => By(filtered, r => r.Device.Name, descending),
        };
        return [.. ordered.ThenBy(r => r.Device.Name, StringComparer.CurrentCultureIgnoreCase).ThenBy(r => r.Device.Id)];
    }

    /// <summary>적용 결과 정렬 순서: 정상 &lt; 보고 없음 &lt; 충돌 &lt; 오류 &lt; 보고를 읽을 수 없음.</summary>
    public static int Severity(DeviceRow row)
    {
        ArgumentNullException.ThrowIfNull(row);
        return row.ReportUnreadable ? 4
            : row.Errors > 0 || row.Report?.DriverState == DriverState.Failed ? 3
            : row.Conflicts > 0 ? 2
            : row.Report is null ? 1
            : 0;
    }

    private static IOrderedEnumerable<DeviceRow> By<TKey>(IEnumerable<DeviceRow> rows, Func<DeviceRow, TKey> key, bool descending)
    {
        IComparer<TKey> comparer = typeof(TKey) == typeof(string) ? (IComparer<TKey>)StringComparer.CurrentCultureIgnoreCase : Comparer<TKey>.Default;
        return descending ? rows.OrderByDescending(key, comparer) : rows.OrderBy(key, comparer);
    }
}
