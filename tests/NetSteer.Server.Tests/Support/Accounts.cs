using System.Collections.Concurrent;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using NetSteer.Server.Auth;
using NetSteer.Server.Data;

namespace NetSteer.Server.Tests.Support;

/// <summary>계정을 바로 만들어 두는 준비 단계(인증 앱 등록까지 끝난 상태).</summary>
public static class Accounts
{
    public const string Password = "correct horse battery";

    public static async Task<(AdminActor Actor, byte[] Key)> UserAsync(this ServerFixture server, string name = "kim", string role = Roles.Admin)
    {
        var created = await server.WithAsync<UserAdminService, AdminUser>(u => u.CreateAsync(name, Password, role, "(시험 준비)"));
        var key = Base32.Encode(RandomNumberGenerator.GetBytes(20));
        await using (var scope = server.App.Services.CreateAsyncScope())
        {
            var users = scope.ServiceProvider.GetRequiredService<UserManager<AdminUser>>();
            var user = (await users.FindByIdAsync(created.Id))!;
            var store = (IUserAuthenticatorKeyStore<AdminUser>)scope.ServiceProvider.GetRequiredService<IUserStore<AdminUser>>();
            await store.SetAuthenticatorKeyAsync(user, key, CancellationToken.None);
            user.TwoFactorEnabled = true;
            Assert.True((await users.UpdateAsync(user)).Succeeded);
        }

        return (new AdminActor(created.Id, name, role == Roles.Admin), Base32.Decode(key));
    }

    /// <summary>지금 시계의 코드.</summary>
    public static string Code(this ServerFixture server, byte[] key) => Totp.Code(key, Totp.StepAt(server.Time.Now));

    /// <summary>30초 넘겨 다음 구간의 코드.</summary>
    public static string NextCode(this ServerFixture server, byte[] key)
    {
        server.Time.Advance(Totp.Step);
        return server.Code(key);
    }

    /// <summary>지금 코드와 다른 6자리.</summary>
    public static string WrongCode(string right) => right == "000000" ? "111111" : "000000";

    public static Task<List<AuditEntry>> AuditAsync(this ServerFixture server, string action) =>
        server.DbAsync(db => Task.FromResult(db.Audit.Where(a => a.Action == action).OrderBy(a => a.Id).ToList()));
}

/// <summary>로그 줄을 모은다(설치 코드가 콘솔에 나오는지 본다).</summary>
public sealed class CapturedLogs : ILoggerProvider
{
    public ConcurrentQueue<string> Lines { get; } = new();

    public ILogger CreateLogger(string categoryName) => new Logger(this);

    public void Dispose()
    {
    }

    private sealed class Logger(CapturedLogs owner) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
            owner.Lines.Enqueue(formatter(state, exception));
    }
}
