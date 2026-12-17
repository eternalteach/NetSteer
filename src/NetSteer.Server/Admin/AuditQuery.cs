using Microsoft.EntityFrameworkCore;
using NetSteer.Server.Data;

namespace NetSteer.Server.Admin;

/// <summary>감사 기록 화면의 거르기: 기간, 사용자, 종류(작업 이름 앞부분, 예 "policy").</summary>
public sealed record AuditFilter(DateTimeOffset? From = null, DateTimeOffset? To = null, string? User = null, string? Kind = null, int Take = 200);

public sealed class AuditQuery(ServerDb db)
{
    public const int MaxTake = 1000;

    /// <summary>새것부터.</summary>
    public async Task<IReadOnlyList<AuditEntry>> SearchAsync(AuditFilter filter, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(filter);
        var query = db.Audit.AsNoTracking();
        if (filter.From is { } from)
        {
            query = query.Where(a => a.At >= from);
        }

        if (filter.To is { } to)
        {
            query = query.Where(a => a.At < to);
        }

        if (!string.IsNullOrWhiteSpace(filter.User))
        {
            var user = filter.User.Trim();
            query = query.Where(a => a.User == user);
        }

        if (!string.IsNullOrWhiteSpace(filter.Kind))
        {
            var kind = filter.Kind.Trim();
            query = query.Where(a => a.Action == kind || a.Action.StartsWith(kind + "."));
        }

        return await query.OrderByDescending(a => a.Id).Take(Math.Clamp(filter.Take, 1, MaxTake)).ToListAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>거르기 목록에 쓸 사용자 이름.</summary>
    public async Task<IReadOnlyList<string>> UsersAsync(CancellationToken cancellationToken = default) =>
        await db.Audit.AsNoTracking().Select(a => a.User).Distinct().OrderBy(u => u).ToListAsync(cancellationToken).ConfigureAwait(false);
}
