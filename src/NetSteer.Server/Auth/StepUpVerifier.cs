using Microsoft.AspNetCore.Identity;
using NetSteer.Server.Admin;
using NetSteer.Server.Data;

namespace NetSteer.Server.Auth;

/// <summary>
/// 중요한 작업 직전 TOTP 다시 받기(결정 4): 배포, 여러 PC 명령, 토큰 만들기, 사용자 관리, 서명 키 관리.
/// 작업마다 새 코드를 받고, 로그인에 쓴 구간을 포함해 이미 받은 30초 구간의 코드는 받지 않는다. 유예 시간은 없다.
/// 틀린 코드는 로그인 실패와 같이 세어 5회면 잠근다.
/// </summary>
public sealed class StepUpVerifier(UserManager<AdminUser> users, ServerDb db, AuditLog audit, TimeProvider time)
{
    public const string Refused = "인증 코드가 맞지 않거나 이미 쓴 코드입니다. 인증 앱에 다음 코드가 뜨면 넣으세요.";

    public async Task VerifyAsync(string userId, string? code, string action, CancellationToken cancellationToken = default)
    {
        var user = await users.FindByIdAsync(userId).ConfigureAwait(false);
        if (user is null || user.Disabled)
        {
            throw new RejectedException("계정을 쓸 수 없습니다. 다시 로그인하세요.");
        }

        if (user.LockoutEnd is { } end && end > time.GetUtcNow())
        {
            throw new RejectedException(LoginResult.LockedMessage);
        }

        var key = user.TwoFactorEnabled ? await users.GetAuthenticatorKeyAsync(user).ConfigureAwait(false) : null;
        var step = key is null ? null : Totp.Match(Base32.Decode(key), code, time.GetUtcNow());
        if (step is not null && step > user.LastTotpStep)
        {
            user.LastTotpStep = step.Value;
            if ((await users.UpdateAsync(user).ConfigureAwait(false)).Succeeded)
            {
                return;
            }

            // 같은 계정의 다른 요청이 먼저 저장했다. 같은 코드를 두 번 쓴 것일 수 있어 받지 않는다.
            db.ChangeTracker.Clear();
            user = await users.FindByIdAsync(userId).ConfigureAwait(false)
                ?? throw new RejectedException("계정을 쓸 수 없습니다. 다시 로그인하세요.");
        }

        await db.Entry(user).ReloadAsync(cancellationToken).ConfigureAwait(false);
        user.ConcurrencyStamp = Guid.NewGuid().ToString();
        user.AccessFailedCount++;
        var locked = user.AccessFailedCount >= LoginService.MaxFailures;
        if (locked)
        {
            user.AccessFailedCount = 0;
            user.LockoutEnd = time.GetUtcNow() + LoginService.LockoutTime;
        }

        audit.Record(user.UserName!, AuditActions.StepUpFailed, action, locked ? "잠김" : null);
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        throw new RejectedException(locked ? LoginResult.LockedMessage : Refused);
    }
}
