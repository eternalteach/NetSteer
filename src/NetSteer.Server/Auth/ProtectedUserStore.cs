using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using NetSteer.Server.Data;
using NetSteer.Server.Hosting;

namespace NetSteer.Server.Auth;

/// <summary>
/// Identity 저장소에서 두 가지를 바꾼다: 인증 앱 비밀은 Data Protection으로 암호화해 두고,
/// 복구 코드는 해시만 남겨 한 번 쓰면 지운다(Identity 기본은 둘 다 원문 저장).
/// </summary>
public sealed class ProtectedUserStore(ServerDb context, KeyProtector protector, IdentityErrorDescriber? describer = null)
    : UserStore<AdminUser, IdentityRole, ServerDb>(context, describer)
{
    private const string InternalProvider = "[AspNetUserStore]";
    private const string KeyName = "AuthenticatorKey";
    private const string CodesName = "RecoveryCodes";

    public override Task SetAuthenticatorKeyAsync(AdminUser user, string key, CancellationToken cancellationToken) =>
        SetTokenAsync(user, InternalProvider, KeyName, protector.Protect(Encoding.UTF8.GetBytes(key)), cancellationToken);

    public override async Task<string?> GetAuthenticatorKeyAsync(AdminUser user, CancellationToken cancellationToken)
    {
        var stored = await GetTokenAsync(user, InternalProvider, KeyName, cancellationToken).ConfigureAwait(false);
        return stored is null ? null : Encoding.UTF8.GetString(protector.Unprotect(stored));
    }

    public override Task ReplaceCodesAsync(AdminUser user, IEnumerable<string> recoveryCodes, CancellationToken cancellationToken) =>
        SetTokenAsync(user, InternalProvider, CodesName, string.Join(";", recoveryCodes.Select(Hash)), cancellationToken);

    public override async Task<bool> RedeemCodeAsync(AdminUser user, string code, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(code);
        var hashes = await StoredAsync(user, cancellationToken).ConfigureAwait(false);
        var wanted = Encoding.ASCII.GetBytes(Hash(code));
        var match = hashes.FirstOrDefault(h => CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(h), wanted));
        if (match is null)
        {
            return false;
        }

        await SetTokenAsync(user, InternalProvider, CodesName, string.Join(";", hashes.Where(h => h != match)), cancellationToken).ConfigureAwait(false);
        return true;
    }

    public override async Task<int> CountCodesAsync(AdminUser user, CancellationToken cancellationToken) =>
        (await StoredAsync(user, cancellationToken).ConfigureAwait(false)).Count;

    private async Task<List<string>> StoredAsync(AdminUser user, CancellationToken cancellationToken) =>
        [.. ((await GetTokenAsync(user, InternalProvider, CodesName, cancellationToken).ConfigureAwait(false)) ?? "").Split(';', StringSplitOptions.RemoveEmptyEntries)];

    /// <summary>대소문자와 구분 기호를 무시한 SHA-256.</summary>
    private static string Hash(string code) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(new string([.. code.Where(char.IsAsciiLetterOrDigit).Select(char.ToUpperInvariant)]))));
}
