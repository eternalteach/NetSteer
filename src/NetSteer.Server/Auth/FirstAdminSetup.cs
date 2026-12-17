using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using NetSteer.Server.Admin;
using NetSteer.Server.Data;

namespace NetSteer.Server.Auth;

/// <summary>
/// 첫 관리자 만들기(결정 2). 계정이 하나도 없을 때 서버가 시작하면서 일회용 설치 코드를 콘솔(로그)에 한 번 보여주고,
/// 첫 설정 화면은 그 코드가 있어야 계정을 만든다. 계정이 생기면 다시 열리지 않는다.
/// 설치 코드는 메모리에 해시로만 두고, 5번 틀리면 서버를 다시 시작해야 새 코드가 나온다.
/// </summary>
public sealed partial class FirstAdminSetup(IServiceScopeFactory scopes, TimeProvider time, ILogger<FirstAdminSetup> logger) : IDisposable
{
    public const int MaxAttempts = 5;
    public const string CodeRefused = "설치 코드가 맞지 않습니다. 서버를 시작할 때 콘솔(로그)에 나온 코드를 넣으세요.";
    public const string Closed = "첫 관리자 설정은 이미 끝났거나 닫혔습니다.";

    private readonly SemaphoreSlim _gate = new(1, 1);
    private byte[]? _codeHash;
    private int _attemptsLeft;
    private string? _pendingKey;

    /// <summary>시작할 때 한 번. 계정이 없으면 설치 코드를 만들어 로그에 남긴다.</summary>
    public async Task PrepareAsync(CancellationToken cancellationToken = default)
    {
        if (!await NoUsersAsync(cancellationToken).ConfigureAwait(false))
        {
            return;
        }

        var code = NewCode();
        _codeHash = Hash(code);
        _attemptsLeft = MaxAttempts;
        LogCode(logger, code);
    }

    public async Task<bool> IsOpenAsync(CancellationToken cancellationToken = default) =>
        _codeHash is not null && _attemptsLeft > 0 && await NoUsersAsync(cancellationToken).ConfigureAwait(false);

    /// <summary>설치 코드를 확인하고, 인증 앱에 넣을 비밀을 만든다(화면에 보여줄 값).</summary>
    public async Task<TotpEnrollment> StartAsync(string? setupCode, string userName, CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await CheckCodeAsync(setupCode, cancellationToken).ConfigureAwait(false);
            _pendingKey ??= Base32.Encode(RandomNumberGenerator.GetBytes(20));
            var name = (userName ?? string.Empty).Trim();
            return new TotpEnrollment(name, _pendingKey, Totp.Uri(LoginService.Issuer, name, _pendingKey));
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>
    /// 계정을 만든다: 관리자 역할, 비밀번호, 인증 앱(첫 코드로 확인), 복구 코드. 복구 코드는 이 반환값에만 있다.
    /// </summary>
    public async Task<(AdminUser User, IReadOnlyList<string> RecoveryCodes)> CompleteAsync(
        string? setupCode, string userName, string password, string? totpCode, CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await CheckCodeAsync(setupCode, cancellationToken).ConfigureAwait(false);
            var key = _pendingKey ?? throw new RejectedException("인증 앱 비밀을 먼저 받으세요.");
            var step = Totp.Match(Base32.Decode(key), totpCode, time.GetUtcNow())
                ?? throw new RejectedException("인증 코드가 맞지 않습니다. 인증 앱에 보이는 6자리를 넣으세요.");

            await using var scope = scopes.CreateAsyncScope();
            var users = scope.ServiceProvider.GetRequiredService<UserManager<AdminUser>>();
            var db = scope.ServiceProvider.GetRequiredService<ServerDb>();
            var user = new AdminUser { UserName = (userName ?? string.Empty).Trim(), LockoutEnabled = true, LastTotpStep = step, TwoFactorEnabled = true };
            await UserAdminService.CreateCheckedAsync(users, user, password, Roles.Admin).ConfigureAwait(false);
            var keys = (IUserAuthenticatorKeyStore<AdminUser>)scope.ServiceProvider.GetRequiredService<IUserStore<AdminUser>>();
            await keys.SetAuthenticatorKeyAsync(user, key, cancellationToken).ConfigureAwait(false);
            await UserAdminService.SucceedOrThrow(users.UpdateAsync(user)).ConfigureAwait(false);
            var codes = await users.GenerateNewTwoFactorRecoveryCodesAsync(user, LoginService.RecoveryCodeCount).ConfigureAwait(false)
                ?? throw new InvalidOperationException("복구 코드를 만들지 못했습니다.");
            scope.ServiceProvider.GetRequiredService<AuditLog>().Record(user.UserName!, AuditActions.FirstAdminCreated, user.UserName!);
            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);

            _codeHash = null;
            _pendingKey = null;
            return (user, [.. codes]);
        }
        finally
        {
            _gate.Release();
        }
    }

    public void Dispose() => _gate.Dispose();

    private async Task CheckCodeAsync(string? setupCode, CancellationToken cancellationToken)
    {
        if (_codeHash is null || _attemptsLeft <= 0 || !await NoUsersAsync(cancellationToken).ConfigureAwait(false))
        {
            throw new RejectedException(Closed);
        }

        if (!CryptographicOperations.FixedTimeEquals(Hash(setupCode ?? string.Empty), _codeHash))
        {
            _attemptsLeft--;
            if (_attemptsLeft == 0)
            {
                _pendingKey = null;
                LogClosed(logger, MaxAttempts);
            }

            throw new RejectedException(CodeRefused);
        }
    }

    private async Task<bool> NoUsersAsync(CancellationToken cancellationToken)
    {
        await using var scope = scopes.CreateAsyncScope();
        return !await scope.ServiceProvider.GetRequiredService<ServerDb>().Users.AnyAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>헷갈리는 글자(0/O, 1/I)를 뺀 12자, 4자씩 묶음.</summary>
    private static string NewCode()
    {
        const string alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
        var chars = RandomNumberGenerator.GetItems<char>(alphabet, 12);
        return $"{new string(chars, 0, 4)}-{new string(chars, 4, 4)}-{new string(chars, 8, 4)}";
    }

    private static byte[] Hash(string code) =>
        SHA256.HashData(Encoding.UTF8.GetBytes(new string([.. code.Where(char.IsAsciiLetterOrDigit).Select(char.ToUpperInvariant)])));

    [LoggerMessage(Level = LogLevel.Warning, Message = "관리자 계정이 아직 없습니다. 관리 화면 첫 설정에 넣을 일회용 설치 코드: {Code}")]
    private static partial void LogCode(ILogger logger, string code);

    [LoggerMessage(Level = LogLevel.Warning, Message = "설치 코드를 {Attempts}번 틀려 첫 설정을 닫았습니다. 서버를 다시 시작하면 새 코드가 나옵니다.")]
    private static partial void LogClosed(ILogger logger, int attempts);
}
