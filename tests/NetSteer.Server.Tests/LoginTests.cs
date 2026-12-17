using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using NetSteer.Server.Admin;
using NetSteer.Server.Auth;
using NetSteer.Server.Data;
using NetSteer.Server.Hosting;
using NetSteer.Server.Tests.Support;

namespace NetSteer.Server.Tests;

public sealed class LoginTests : IAsyncLifetime
{
    private ServerFixture _server = null!;

    public async Task InitializeAsync() => _server = await ServerFixture.StartAsync();

    public async Task DisposeAsync() => await _server.DisposeAsync();

    private Task<LoginResult> LoginAsync(string name, string password, string? code) =>
        _server.WithAsync<LoginService, LoginResult>(l => l.SignInAsync(name, password, code));

    [Fact]
    public async Task Password_and_authenticator_code_sign_in_and_are_audited()
    {
        var (actor, key) = await _server.UserAsync();
        var result = await LoginAsync("kim", Accounts.Password, _server.Code(key));
        Assert.Equal(LoginOutcome.Succeeded, result.Outcome);
        Assert.Equal(actor.UserId, result.User!.Id);
        var audit = Assert.Single(await _server.AuditAsync(AuditActions.LoginSucceeded));
        Assert.Equal("kim", audit.User);
        Assert.Equal("인증 앱", audit.Detail);
    }

    [Fact]
    public async Task Password_alone_or_wrong_code_does_not_sign_in()
    {
        var (_, key) = await _server.UserAsync();
        Assert.Equal(LoginOutcome.Failed, (await LoginAsync("kim", Accounts.Password, null)).Outcome);
        Assert.Equal(LoginOutcome.Failed, (await LoginAsync("kim", Accounts.Password, Accounts.WrongCode(_server.Code(key)))).Outcome);
        Assert.Equal(LoginOutcome.Failed, (await LoginAsync("kim", "wrong password!!", _server.Code(key))).Outcome);
        Assert.Equal(3, (await _server.AuditAsync(AuditActions.LoginFailed)).Count);
    }

    [Fact]
    public async Task The_same_thirty_second_code_is_accepted_once()
    {
        var (_, key) = await _server.UserAsync();
        var code = _server.Code(key);
        Assert.Equal(LoginOutcome.Succeeded, (await LoginAsync("kim", Accounts.Password, code)).Outcome);
        Assert.Equal(LoginOutcome.Failed, (await LoginAsync("kim", Accounts.Password, code)).Outcome);
        Assert.Equal(LoginOutcome.Succeeded, (await LoginAsync("kim", Accounts.Password, _server.NextCode(key))).Outcome);
    }

    [Fact]
    public async Task Five_failures_lock_for_fifteen_minutes()
    {
        var (_, key) = await _server.UserAsync();
        for (var i = 0; i < 4; i++)
        {
            Assert.Equal(LoginOutcome.Failed, (await LoginAsync("kim", "wrong password!!", null)).Outcome);
        }

        var fifth = await LoginAsync("kim", "wrong password!!", null);
        Assert.Equal(LoginOutcome.LockedOut, fifth.Outcome);
        Assert.Equal(LoginResult.LockedMessage, fifth.Message);
        Assert.Single(await _server.AuditAsync(AuditActions.LoginLockedOut));

        // 잠긴 동안은 맞는 비밀번호와 코드도 받지 않는다.
        Assert.Equal(LoginOutcome.LockedOut, (await LoginAsync("kim", Accounts.Password, _server.Code(key))).Outcome);

        _server.Time.Advance(TimeSpan.FromMinutes(14));
        Assert.Equal(LoginOutcome.LockedOut, (await LoginAsync("kim", Accounts.Password, _server.Code(key))).Outcome);
        _server.Time.Advance(TimeSpan.FromMinutes(1) + TimeSpan.FromSeconds(1));
        Assert.Equal(LoginOutcome.Succeeded, (await LoginAsync("kim", Accounts.Password, _server.Code(key))).Outcome);
    }

    [Fact]
    public async Task Unknown_and_disabled_accounts_get_the_same_answer_as_a_wrong_password()
    {
        var (_, key) = await _server.UserAsync("kim");
        var (lee, leeKey) = await _server.UserAsync("lee");
        var (admin, _) = await _server.UserAsync("park");
        await _server.WithAsync<UserAdminService>(u => u.SetDisabledAsync(lee.UserId, true, admin.UserName));

        var unknown = await LoginAsync("nobody", Accounts.Password, _server.Code(key));
        var disabled = await LoginAsync("lee", Accounts.Password, _server.Code(leeKey));
        var wrong = await LoginAsync("kim", "wrong password!!", _server.Code(key));
        Assert.All(new[] { unknown, disabled, wrong }, r =>
        {
            Assert.Equal(LoginOutcome.Failed, r.Outcome);
            Assert.Equal(LoginResult.FailedMessage, r.Message);
        });
    }

    [Fact]
    public async Task Recovery_codes_work_once_and_are_stored_only_as_hashes()
    {
        var (actor, _) = await _server.UserAsync();
        var codes = await _server.WithAsync<UserManager<AdminUser>, IEnumerable<string>?>(async users =>
            await users.GenerateNewTwoFactorRecoveryCodesAsync((await users.FindByIdAsync(actor.UserId))!, 10));
        var list = codes!.ToList();
        Assert.Equal(10, list.Count);

        var stored = await _server.DbAsync(db => db.UserTokens.SingleAsync(t => t.UserId == actor.UserId && t.Name == "RecoveryCodes"));
        Assert.DoesNotContain(list[0], stored.Value!, StringComparison.OrdinalIgnoreCase);

        Assert.Equal(LoginOutcome.Succeeded, (await LoginAsync("kim", Accounts.Password, list[0])).Outcome);
        Assert.Equal(LoginOutcome.Failed, (await LoginAsync("kim", Accounts.Password, list[0])).Outcome);
        Assert.Equal(LoginOutcome.Succeeded, (await LoginAsync("kim", Accounts.Password, list[1].ToLowerInvariant())).Outcome);
        Assert.Equal("복구 코드", (await _server.AuditAsync(AuditActions.LoginSucceeded))[^1].Detail);
        Assert.Equal(8, await _server.WithAsync<UserManager<AdminUser>, int>(async u => await u.CountRecoveryCodesAsync((await u.FindByIdAsync(actor.UserId))!)));
    }

    [Fact]
    public async Task Authenticator_secret_is_stored_encrypted()
    {
        var (actor, key) = await _server.UserAsync();
        var stored = await _server.DbAsync(db => db.UserTokens.SingleAsync(t => t.UserId == actor.UserId && t.Name == "AuthenticatorKey"));
        Assert.NotEqual(Base32.Encode(key), stored.Value);
        Assert.DoesNotContain(Base32.Encode(key), stored.Value!, StringComparison.Ordinal);
        var read = await _server.WithAsync<UserManager<AdminUser>, string?>(async u => await u.GetAuthenticatorKeyAsync((await u.FindByIdAsync(actor.UserId))!));
        Assert.Equal(Base32.Encode(key), read);
    }

    [Fact]
    public async Task A_new_account_registers_its_authenticator_at_first_login()
    {
        var (admin, adminKey) = await _server.UserAsync("park");
        await _server.WithAsync<AdminActions>(a => a.CreateUserAsync(admin, _server.Code(adminKey), "choi", Accounts.Password, Roles.Viewer));

        var first = await LoginAsync("choi", Accounts.Password, null);
        Assert.Equal(LoginOutcome.NeedsTotpSetup, first.Outcome);
        Assert.NotNull(first.SetupTicket);

        var enrollment = await _server.WithAsync<LoginService, TotpEnrollment?>(l => l.EnrollmentAsync(first.SetupTicket));
        Assert.NotNull(enrollment);
        Assert.StartsWith("otpauth://totp/NetSteer:choi?secret=", enrollment.Uri, StringComparison.Ordinal);
        var key = Base32.Decode(enrollment.Key);

        // 다시 로그인해도 같은 비밀(등록 중에 바뀌지 않는다).
        var again = await LoginAsync("choi", Accounts.Password, null);
        Assert.Equal(enrollment.Key, (await _server.WithAsync<LoginService, TotpEnrollment?>(l => l.EnrollmentAsync(again.SetupTicket)))!.Key);

        await Assert.ThrowsAsync<RejectedException>(() => _server.WithAsync<LoginService>(l => l.ConfirmTotpAsync(first.SetupTicket, Accounts.WrongCode(_server.Code(key)))));
        var (user, codes) = await _server.WithAsync<LoginService, (AdminUser, IReadOnlyList<string>)>(l => l.ConfirmTotpAsync(first.SetupTicket, _server.Code(key)));
        Assert.True(user.TwoFactorEnabled);
        Assert.Equal(LoginService.RecoveryCodeCount, codes.Count);

        // 등록이 끝나면 표는 다시 쓸 수 없고, 등록에 쓴 코드도 로그인에 다시 쓸 수 없다.
        Assert.Null(await _server.WithAsync<LoginService, TotpEnrollment?>(l => l.EnrollmentAsync(first.SetupTicket)));
        Assert.Equal(LoginOutcome.Failed, (await LoginAsync("choi", Accounts.Password, _server.Code(key))).Outcome);
        Assert.Equal(LoginOutcome.Succeeded, (await LoginAsync("choi", Accounts.Password, _server.NextCode(key))).Outcome);
    }

    [Fact]
    public async Task A_setup_ticket_expires_after_ten_minutes_and_cannot_be_forged()
    {
        await _server.UserAsync("park");
        await _server.WithAsync<UserAdminService>(u => u.CreateAsync("choi", Accounts.Password, Roles.Viewer, "park"));
        var first = await LoginAsync("choi", Accounts.Password, null);
        _server.Time.Advance(LoginService.SetupTicketLifetime + TimeSpan.FromSeconds(1));
        Assert.Null(await _server.WithAsync<LoginService, TotpEnrollment?>(l => l.EnrollmentAsync(first.SetupTicket)));
        Assert.Null(await _server.WithAsync<LoginService, TotpEnrollment?>(l => l.EnrollmentAsync("not-a-ticket")));
        await Assert.ThrowsAsync<RejectedException>(() => _server.WithAsync<LoginService>(l => l.ConfirmTotpAsync(first.SetupTicket, "123456")));
    }

    [Fact]
    public void Cookies_are_http_only_secure_strict_and_expire_after_thirty_idle_minutes()
    {
        var cookie = _server.App.Services.GetRequiredService<IOptionsMonitor<CookieAuthenticationOptions>>().Get(IdentityConstants.ApplicationScheme);
        Assert.Equal(ServerHost.AuthCookie, cookie.Cookie.Name);
        Assert.True(cookie.Cookie.HttpOnly);
        Assert.Equal(CookieSecurePolicy.Always, cookie.Cookie.SecurePolicy);
        Assert.Equal(SameSiteMode.Strict, cookie.Cookie.SameSite);
        Assert.Equal(TimeSpan.FromMinutes(30), cookie.ExpireTimeSpan);
        Assert.True(cookie.SlidingExpiration);

        var antiforgery = _server.App.Services.GetRequiredService<IOptions<AntiforgeryOptions>>().Value;
        Assert.True(antiforgery.Cookie.HttpOnly);
        Assert.Equal(CookieSecurePolicy.Always, antiforgery.Cookie.SecurePolicy);
        Assert.Equal(SameSiteMode.Strict, antiforgery.Cookie.SameSite);

        var stamp = _server.App.Services.GetRequiredService<IOptions<SecurityStampValidatorOptions>>().Value;
        Assert.Equal(TimeSpan.FromMinutes(1), stamp.ValidationInterval);
    }
}
