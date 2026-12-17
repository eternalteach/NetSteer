using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using NetSteer.Server.Admin;
using NetSteer.Server.Auth;
using NetSteer.Server.Data;
using NetSteer.Server.Tests.Support;

namespace NetSteer.Server.Tests;

public sealed partial class FirstAdminTests : IAsyncLifetime, IDisposable
{
    private readonly CapturedLogs _logs = new();
    private ServerFixture _server = null!;

    public async Task InitializeAsync() =>
        _server = await ServerFixture.StartAsync(setup: b => b.Logging.AddProvider(_logs));

    public async Task DisposeAsync() => await _server.DisposeAsync();

    public void Dispose() => _logs.Dispose();

    private FirstAdminSetup Setup => _server.App.Services.GetRequiredService<FirstAdminSetup>();

    private string LoggedCode()
    {
        var line = Assert.Single(_logs.Lines, l => l.Contains("일회용 설치 코드", StringComparison.Ordinal));
        return CodePattern().Match(line).Value;
    }

    [Fact]
    public async Task The_setup_code_is_printed_once_at_start_and_creates_the_first_admin()
    {
        var code = LoggedCode();
        Assert.Matches("^[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}$", code);
        Assert.True(await Setup.IsOpenAsync());

        var enrollment = await Setup.StartAsync(code, "park");
        var key = Base32.Decode(enrollment.Key);
        await Assert.ThrowsAsync<RejectedException>(() => Setup.CompleteAsync(code, "park", Accounts.Password, Accounts.WrongCode(_server.Code(key))));
        var (user, recovery) = await Setup.CompleteAsync(code.ToLowerInvariant().Replace("-", " ", StringComparison.Ordinal), "park", Accounts.Password, _server.Code(key));

        Assert.True(user.TwoFactorEnabled);
        Assert.Equal(LoginService.RecoveryCodeCount, recovery.Count);
        Assert.True(await _server.WithAsync<UserManager<AdminUser>, bool>(async u => await u.IsInRoleAsync((await u.FindByIdAsync(user.Id))!, Roles.Admin)));
        Assert.Single(await _server.AuditAsync(AuditActions.FirstAdminCreated));

        // 화면은 다시 열리지 않는다. 같은 코드로도 안 된다.
        Assert.False(await Setup.IsOpenAsync());
        var closed = await Assert.ThrowsAsync<RejectedException>(() => Setup.StartAsync(code, "lee"));
        Assert.Equal(FirstAdminSetup.Closed, closed.Message);

        // 만든 계정으로 로그인된다. 설정에 쓴 코드 구간은 다시 받지 않는다.
        Assert.Equal(LoginOutcome.Failed, (await _server.WithAsync<LoginService, LoginResult>(l => l.SignInAsync("park", Accounts.Password, _server.Code(key)))).Outcome);
        Assert.Equal(LoginOutcome.Succeeded, (await _server.WithAsync<LoginService, LoginResult>(l => l.SignInAsync("park", Accounts.Password, _server.NextCode(key)))).Outcome);
    }

    [Fact]
    public async Task Five_wrong_setup_codes_close_setup_until_restart()
    {
        var code = LoggedCode();
        for (var i = 0; i < FirstAdminSetup.MaxAttempts; i++)
        {
            var ex = await Assert.ThrowsAsync<RejectedException>(() => Setup.StartAsync("AAAA-BBBB-CCCC", "park"));
            Assert.Equal(FirstAdminSetup.CodeRefused, ex.Message);
        }

        Assert.False(await Setup.IsOpenAsync());
        Assert.Equal(FirstAdminSetup.Closed, (await Assert.ThrowsAsync<RejectedException>(() => Setup.StartAsync(code, "park"))).Message);
        Assert.Contains(_logs.Lines, l => l.Contains("서버를 다시 시작하면 새 코드", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Setup_refuses_a_weak_password_and_a_bad_name()
    {
        var code = LoggedCode();
        var key = Base32.Decode((await Setup.StartAsync(code, "park")).Key);
        var weak = await Assert.ThrowsAsync<RejectedException>(() => Setup.CompleteAsync(code, "park", "short", _server.Code(key)));
        Assert.Contains("12자 이상", string.Join(" ", weak.Details), StringComparison.Ordinal);
        await Assert.ThrowsAsync<RejectedException>(() => Setup.CompleteAsync(code, "", Accounts.Password, _server.Code(key)));
        Assert.True(await Setup.IsOpenAsync());
    }

    [Fact]
    public async Task No_code_is_printed_once_an_account_exists()
    {
        await _server.UserAsync("park");
        _logs.Lines.Clear();
        await Setup.PrepareAsync();
        Assert.DoesNotContain(_logs.Lines, l => l.Contains("일회용 설치 코드", StringComparison.Ordinal));
        Assert.False(await Setup.IsOpenAsync());
    }

    [GeneratedRegex("[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}")]
    private static partial Regex CodePattern();
}
