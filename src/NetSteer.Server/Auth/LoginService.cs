using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Identity;
using NetSteer.Server.Admin;
using NetSteer.Server.Data;

namespace NetSteer.Server.Auth;

public enum LoginOutcome
{
    /// <summary>비밀번호와 코드가 맞았다. 쿠키를 내준다.</summary>
    Succeeded,

    /// <summary>비밀번호는 맞았고 인증 앱을 아직 등록하지 않았다. 등록 화면으로 보낸다.</summary>
    NeedsTotpSetup,

    Failed,

    LockedOut,
}

/// <summary>로그인 결과. 실패 문장은 계정이 있는지 드러내지 않는다.</summary>
public sealed record LoginResult(LoginOutcome Outcome, AdminUser? User = null, string? SetupTicket = null)
{
    public const string FailedMessage = "아이디, 비밀번호 또는 인증 코드가 맞지 않습니다.";
    public const string LockedMessage = "여러 번 틀려 로그인이 15분 동안 잠겼습니다. 잠금 해제는 다른 관리자도 할 수 있습니다.";

    public string? Message => Outcome switch
    {
        LoginOutcome.Failed => FailedMessage,
        LoginOutcome.LockedOut => LockedMessage,
        _ => null,
    };
}

/// <summary>인증 앱 등록 화면에 보여줄 값.</summary>
public sealed record TotpEnrollment(string UserName, string Key, string Uri);

/// <summary>
/// 비밀번호 + TOTP(또는 복구 코드) 로그인. 5회 틀리면 15분 잠근다(설계 "웹 화면 보호").
/// 잠금은 서버 시계(TimeProvider)로 계산한다. 같은 30초 구간의 TOTP 코드는 두 번 받지 않는다.
/// </summary>
public sealed class LoginService(UserManager<AdminUser> users, ServerDb db, AuditLog audit, TimeProvider time, IDataProtectionProvider protection)
{
    public const int MaxFailures = 5;
    public const string Issuer = "NetSteer";
    public const int RecoveryCodeCount = 10;
    public static readonly TimeSpan LockoutTime = TimeSpan.FromMinutes(15);
    public static readonly TimeSpan SetupTicketLifetime = TimeSpan.FromMinutes(10);

    private readonly IDataProtector _tickets = protection.CreateProtector("NetSteer.Server.TotpSetupTicket.v1");

    public async Task<LoginResult> SignInAsync(string? userName, string? password, string? code, CancellationToken cancellationToken = default)
    {
        var name = Clean(userName);
        var user = name.Length == 0 ? null : await users.FindByNameAsync(name).ConfigureAwait(false);
        if (user is null)
        {
            // 없는 계정도 같은 답을 준다. 비밀번호 해시 시간을 맞추려 한 번 확인한다.
            users.PasswordHasher.HashPassword(new AdminUser(), password ?? string.Empty);
            return await FailAsync(null, name, "없는 계정", cancellationToken).ConfigureAwait(false);
        }

        if (IsLockedOut(user))
        {
            audit.Record(user.UserName!, AuditActions.LoginLockedOut, "로그인", "잠긴 동안 시도");
            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
            return new LoginResult(LoginOutcome.LockedOut);
        }

        if (!await users.CheckPasswordAsync(user, password ?? string.Empty).ConfigureAwait(false))
        {
            return await FailAsync(user, name, "비밀번호", cancellationToken).ConfigureAwait(false);
        }

        if (user.Disabled)
        {
            return await FailAsync(user, name, "비활성화된 계정", cancellationToken).ConfigureAwait(false);
        }

        if (!user.TwoFactorEnabled)
        {
            // 관리자가 만든 계정의 첫 로그인: 인증 앱을 등록해야 들어온다. 쿠키는 아직 주지 않는다.
            if (await users.GetAuthenticatorKeyAsync(user).ConfigureAwait(false) is null)
            {
                await users.ResetAuthenticatorKeyAsync(user).ConfigureAwait(false);
            }

            return new LoginResult(LoginOutcome.NeedsTotpSetup, user, Ticket(user));
        }

        var how = await CheckSecondFactorAsync(user, code).ConfigureAwait(false);
        if (how is null)
        {
            return await FailAsync(user, name, "인증 코드", cancellationToken).ConfigureAwait(false);
        }

        return await SucceedAsync(user, how, cancellationToken).ConfigureAwait(false)
            ? new LoginResult(LoginOutcome.Succeeded, user)
            : await FailAsync(user, name, "같은 코드를 동시에 씀", cancellationToken).ConfigureAwait(false);
    }

    /// <summary>등록 화면에 보여줄 비밀과 인증 앱 주소. 표가 맞지 않거나 기한이 지났으면 null.</summary>
    public async Task<TotpEnrollment?> EnrollmentAsync(string? ticket)
    {
        var user = await TicketUserAsync(ticket).ConfigureAwait(false);
        var key = user is null ? null : await users.GetAuthenticatorKeyAsync(user).ConfigureAwait(false);
        return user is null || key is null ? null : new TotpEnrollment(user.UserName!, key, Totp.Uri(Issuer, user.UserName!, key));
    }

    /// <summary>
    /// 인증 앱의 첫 코드로 등록을 마친다. 맞으면 2단계 인증을 켜고 복구 코드를 한 번만 돌려준다(서버에는 해시만 남는다).
    /// 틀리면 로그인 실패로 센다.
    /// </summary>
    public async Task<(AdminUser User, IReadOnlyList<string> RecoveryCodes)> ConfirmTotpAsync(string? ticket, string? code, CancellationToken cancellationToken = default)
    {
        var user = await TicketUserAsync(ticket).ConfigureAwait(false)
            ?? throw new RejectedException("등록 시간이 지났습니다. 다시 로그인하세요.");
        if (IsLockedOut(user))
        {
            throw new RejectedException(LoginResult.LockedMessage);
        }

        var key = await users.GetAuthenticatorKeyAsync(user).ConfigureAwait(false);
        var step = key is null ? null : Totp.Match(Base32.Decode(key), code, time.GetUtcNow());
        if (step is null || step <= user.LastTotpStep)
        {
            await FailAsync(user, user.UserName!, "인증 앱 등록 코드", cancellationToken).ConfigureAwait(false);
            throw new RejectedException("인증 코드가 맞지 않습니다. 인증 앱에 보이는 6자리를 넣으세요.");
        }

        user.LastTotpStep = step.Value;
        user.TwoFactorEnabled = true;
        if (!await SucceedAsync(user, "인증 앱 등록", cancellationToken).ConfigureAwait(false))
        {
            throw new RejectedException("인증 코드가 맞지 않습니다. 인증 앱에 보이는 6자리를 넣으세요.");
        }

        var codes = await users.GenerateNewTwoFactorRecoveryCodesAsync(user, RecoveryCodeCount).ConfigureAwait(false)
            ?? throw new InvalidOperationException("복구 코드를 만들지 못했습니다.");
        return (user, [.. codes]);
    }

    public bool IsLockedOut(AdminUser user)
    {
        ArgumentNullException.ThrowIfNull(user);
        return user.LockoutEnd is { } end && end > time.GetUtcNow();
    }

    /// <summary>6자리면 TOTP(사용한 구간 기록), 아니면 복구 코드(한 번 쓰면 지움). 맞은 방법 이름, 틀리면 null.</summary>
    private async Task<string?> CheckSecondFactorAsync(AdminUser user, string? code)
    {
        var text = (code ?? string.Empty).Trim();
        if (text.Length == 0)
        {
            return null;
        }

        var digits = text.Replace(" ", "", StringComparison.Ordinal);
        if (digits.Length == 6 && digits.All(char.IsAsciiDigit))
        {
            var key = await users.GetAuthenticatorKeyAsync(user).ConfigureAwait(false);
            var step = key is null ? null : Totp.Match(Base32.Decode(key), digits, time.GetUtcNow());
            if (step is null || step <= user.LastTotpStep)
            {
                return null;
            }

            user.LastTotpStep = step.Value;
            return "인증 앱";
        }

        return (await users.RedeemTwoFactorRecoveryCodeAsync(user, text).ConfigureAwait(false)).Succeeded ? "복구 코드" : null;
    }

    /// <summary>사용한 코드 구간과 실패 횟수를 저장한다. 같은 계정으로 동시에 들어온 요청이 먼저 저장했으면 false.</summary>
    private async Task<bool> SucceedAsync(AdminUser user, string how, CancellationToken cancellationToken)
    {
        user.AccessFailedCount = 0;
        user.LockoutEnd = null;
        var updated = await users.UpdateAsync(user).ConfigureAwait(false);
        if (!updated.Succeeded)
        {
            return false;
        }

        audit.Record(user.UserName!, AuditActions.LoginSucceeded, "로그인", how);
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        return true;
    }

    private async Task<LoginResult> FailAsync(AdminUser? user, string name, string reason, CancellationToken cancellationToken)
    {
        var locked = false;
        if (user is not null)
        {
            // 엔터티를 다시 읽어 동시 실패가 서로를 덮어쓰지 않게 한다.
            await db.Entry(user).ReloadAsync(cancellationToken).ConfigureAwait(false);
            user.ConcurrencyStamp = Guid.NewGuid().ToString();
            user.AccessFailedCount++;
            if (user.AccessFailedCount >= MaxFailures)
            {
                user.AccessFailedCount = 0;
                user.LockoutEnd = time.GetUtcNow() + LockoutTime;
                locked = true;
            }
        }

        audit.Record(name.Length == 0 ? "(빈 이름)" : name, AuditActions.LoginFailed, "로그인", reason);
        if (locked)
        {
            audit.Record(name, AuditActions.LoginLockedOut, "로그인", $"{MaxFailures}회 실패, {LockoutTime.TotalMinutes:0}분");
        }

        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        return new LoginResult(locked ? LoginOutcome.LockedOut : LoginOutcome.Failed);
    }

    private string Ticket(AdminUser user)
    {
        var payload = JsonSerializer.Serialize(new SetupTicket(user.Id, user.SecurityStamp ?? string.Empty, time.GetUtcNow() + SetupTicketLifetime));
        return _tickets.Protect(payload);
    }

    private async Task<AdminUser?> TicketUserAsync(string? ticket)
    {
        if (string.IsNullOrEmpty(ticket))
        {
            return null;
        }

        SetupTicket? parsed;
        try
        {
            parsed = JsonSerializer.Deserialize<SetupTicket>(_tickets.Unprotect(ticket));
        }
        catch (Exception ex) when (ex is System.Security.Cryptography.CryptographicException or JsonException or FormatException)
        {
            return null;
        }

        if (parsed is null || parsed.ExpiresAt <= time.GetUtcNow())
        {
            return null;
        }

        var user = await users.FindByIdAsync(parsed.UserId).ConfigureAwait(false);
        return user is null || user.Disabled || user.TwoFactorEnabled || user.SecurityStamp != parsed.Stamp ? null : user;
    }

    private static string Clean(string? userName)
    {
        var name = (userName ?? string.Empty).Trim();
        return name.Length > 64 ? name[..64] : name;
    }

    private sealed record SetupTicket(string UserId, string Stamp, DateTimeOffset ExpiresAt);
}
