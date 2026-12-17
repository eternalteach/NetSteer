using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using NetSteer.Server.Data;

namespace NetSteer.Server.Admin;

public sealed partial class GroupService(ServerDb db, AuditLog audit)
{
    public Task<List<DeviceGroup>> ListAsync(CancellationToken cancellationToken = default) =>
        db.Groups.AsNoTracking().OrderBy(g => g.Name).ToListAsync(cancellationToken);

    /// <summary>그룹 id는 서명된 정책 안에 들어가므로 만든 뒤 바꾸지 않는다.</summary>
    public async Task<DeviceGroup> CreateAsync(string id, string name, string? description, string user, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrEmpty(id) || !GroupId().IsMatch(id))
        {
            throw new RejectedException("그룹 id는 영문 소문자, 숫자, -로 2~64자여야 합니다.");
        }

        if (string.IsNullOrWhiteSpace(name) || name.Trim().Length > 100)
        {
            throw new RejectedException("그룹 이름은 1~100자여야 합니다.");
        }

        if (await db.Groups.AnyAsync(g => g.Id == id, cancellationToken).ConfigureAwait(false))
        {
            throw new RejectedException($"그룹 {id}이 이미 있습니다.");
        }

        var group = new DeviceGroup { Id = id, Name = name.Trim(), Description = description?.Trim() };
        db.Groups.Add(group);
        audit.Record(user, AuditActions.GroupCreated, id, group.Name);
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        return group;
    }

    [GeneratedRegex("^[a-z0-9][a-z0-9-]{1,63}$", RegexOptions.CultureInvariant)]
    private static partial Regex GroupId();
}
