using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using NetSteer.Server.Admin;
using NetSteer.Server.Data;

namespace NetSteer.Server.Auth;

/// <summary>사용자 화면에 보여줄 한 줄.</summary>
public sealed record UserRow(string Id, string UserName, string Role, bool Disabled, bool LockedOut, bool TwoFactorEnabled, int RecoveryCodesLeft);

/// <summary>
/// 관리자·보기 전용 계정 만들기, 잠금 해제, 비활성화(설계 "사용자" 화면). 마지막으로 쓸 수 있는 관리자는 비활성화할 수 없다.
/// 비활성화하면 보안 표식을 바꿔 열린 로그인도 곧 끊긴다.
/// </summary>
public sealed class UserAdminService(UserManager<AdminUser> users, ServerDb db, AuditLog audit, TimeProvider time)
{
    public const int MinPasswordLength = 12;

    public async Task<IReadOnlyList<UserRow>> ListAsync(CancellationToken cancellationToken = default)
    {
        var all = await db.Users.AsNoTracking().OrderBy(u => u.UserName).ToListAsync(cancellationToken).ConfigureAwait(false);
        var admins = await AdminIdsAsync(cancellationToken).ConfigureAwait(false);
        var rows = new List<UserRow>(all.Count);
        foreach (var user in all)
        {
            rows.Add(new UserRow(
                user.Id,
                user.UserName!,
                admins.Contains(user.Id) ? Roles.Admin : Roles.Viewer,
                user.Disabled,
                user.LockoutEnd is { } end && end > time.GetUtcNow(),
                user.TwoFactorEnabled,
                await users.CountRecoveryCodesAsync(user).ConfigureAwait(false)));
        }

        return rows;
    }

    /// <summary>새 계정. 처음 로그인할 때 인증 앱을 등록해야 들어온다.</summary>
    public async Task<AdminUser> CreateAsync(string userName, string password, string role, string actor, CancellationToken cancellationToken = default)
    {
        var user = new AdminUser { UserName = (userName ?? string.Empty).Trim(), LockoutEnabled = true };
        await CreateCheckedAsync(users, user, password, role).ConfigureAwait(false);
        audit.Record(actor, AuditActions.UserCreated, user.UserName!, role == Roles.Admin ? "관리자" : "보기 전용");
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        return user;
    }

    public async Task SetDisabledAsync(string userId, bool disabled, string actor, CancellationToken cancellationToken = default)
    {
        var user = await FindAsync(userId).ConfigureAwait(false);
        if (user.Disabled == disabled)
        {
            return;
        }

        if (disabled && await users.IsInRoleAsync(user, Roles.Admin).ConfigureAwait(false) && !await OtherActiveAdminAsync(user.Id, cancellationToken).ConfigureAwait(false))
        {
            throw new RejectedException("쓸 수 있는 관리자가 이 계정 하나뿐이라 비활성화할 수 없습니다. 다른 관리자를 먼저 만드세요.");
        }

        user.Disabled = disabled;
        await SucceedOrThrow(users.UpdateAsync(user)).ConfigureAwait(false);
        await SucceedOrThrow(users.UpdateSecurityStampAsync(user)).ConfigureAwait(false);
        audit.Record(actor, AuditActions.UserChanged, user.UserName!, disabled ? "비활성화" : "다시 활성화");
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
    }

    public async Task UnlockAsync(string userId, string actor, CancellationToken cancellationToken = default)
    {
        var user = await FindAsync(userId).ConfigureAwait(false);
        user.LockoutEnd = null;
        user.AccessFailedCount = 0;
        await SucceedOrThrow(users.UpdateAsync(user)).ConfigureAwait(false);
        audit.Record(actor, AuditActions.UserChanged, user.UserName!, "잠금 해제");
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
    }

    internal static async Task CreateCheckedAsync(UserManager<AdminUser> users, AdminUser user, string password, string role)
    {
        if (role is not (Roles.Admin or Roles.Viewer))
        {
            throw new RejectedException("역할은 관리자 또는 보기 전용이어야 합니다.");
        }

        if (string.IsNullOrEmpty(user.UserName) || user.UserName.Length > 64)
        {
            throw new RejectedException("아이디는 1~64자여야 합니다.");
        }

        await SucceedOrThrow(users.CreateAsync(user, password ?? string.Empty)).ConfigureAwait(false);
        await SucceedOrThrow(users.AddToRoleAsync(user, role)).ConfigureAwait(false);
    }

    internal static async Task SucceedOrThrow(Task<IdentityResult> operation)
    {
        var result = await operation.ConfigureAwait(false);
        if (!result.Succeeded)
        {
            throw new RejectedException("계정을 저장하지 못했습니다.", [.. result.Errors.Select(Describe)]);
        }
    }

    private static string Describe(IdentityError error) => error.Code switch
    {
        nameof(IdentityErrorDescriber.DuplicateUserName) => "이미 있는 아이디입니다.",
        nameof(IdentityErrorDescriber.InvalidUserName) => "아이디에는 영문, 숫자, - . _ @ + 만 쓸 수 있습니다.",
        nameof(IdentityErrorDescriber.PasswordTooShort) => $"비밀번호는 {MinPasswordLength}자 이상이어야 합니다.",
        nameof(IdentityErrorDescriber.PasswordRequiresUniqueChars) => "비밀번호에 서로 다른 글자를 더 넣으세요.",
        nameof(IdentityErrorDescriber.ConcurrencyFailure) => "다른 곳에서 먼저 바꿨습니다. 다시 열어 확인하세요.",
        _ => error.Description,
    };

    private async Task<AdminUser> FindAsync(string userId) =>
        await users.FindByIdAsync(userId).ConfigureAwait(false) ?? throw new RejectedException("그런 계정이 없습니다.");

    private async Task<HashSet<string>> AdminIdsAsync(CancellationToken cancellationToken)
    {
        var adminRole = await db.Roles.AsNoTracking().FirstOrDefaultAsync(r => r.Name == Roles.Admin, cancellationToken).ConfigureAwait(false);
        return adminRole is null
            ? []
            : [.. await db.UserRoles.AsNoTracking().Where(r => r.RoleId == adminRole.Id).Select(r => r.UserId).ToListAsync(cancellationToken).ConfigureAwait(false)];
    }

    private async Task<bool> OtherActiveAdminAsync(string userId, CancellationToken cancellationToken)
    {
        var admins = await AdminIdsAsync(cancellationToken).ConfigureAwait(false);
        admins.Remove(userId);
        return await db.Users.AnyAsync(u => admins.Contains(u.Id) && !u.Disabled, cancellationToken).ConfigureAwait(false);
    }
}
