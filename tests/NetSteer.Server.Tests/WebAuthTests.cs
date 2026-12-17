using System.Security.Claims;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using NetSteer.Server.Auth;
using NetSteer.Server.Data;
using NetSteer.Server.Hosting;
using NetSteer.Server.Tests.Support;
using NetSteer.Server.Web;

namespace NetSteer.Server.Tests;

/// <summary>열린 화면의 재확인(1분마다): 역할은 DB에서, 비활성화·잠금·스탬프 변경·30분 유휴면 끊는다.</summary>
public sealed class WebAuthTests : IAsyncLifetime
{
    private ServerFixture _server = null!;

    public async Task InitializeAsync() => _server = await ServerFixture.StartAsync();

    public async Task DisposeAsync() => await _server.DisposeAsync();

    private async Task<ClaimsPrincipal> PrincipalAsync(string name)
    {
        await using var scope = _server.App.Services.CreateAsyncScope();
        var users = scope.ServiceProvider.GetRequiredService<UserManager<AdminUser>>();
        var factory = scope.ServiceProvider.GetRequiredService<IUserClaimsPrincipalFactory<AdminUser>>();
        return await factory.CreateAsync((await users.FindByNameAsync(name))!);
    }

    private Task<AdminActor?> ResolveAsync(ClaimsPrincipal principal) =>
        _server.WithAsync<ActorResolver, AdminActor?>(r => r.ResolveAsync(principal));

    [Fact]
    public async Task Actor_comes_from_the_database_role_not_the_cookie()
    {
        var (admin, _) = await _server.UserAsync();
        await _server.UserAsync("park", Roles.Viewer);
        var principal = await PrincipalAsync("park");
        principal.Identities.First().AddClaim(new Claim(ClaimTypes.Role, Roles.Admin));

        var actor = await ResolveAsync(principal);

        Assert.NotNull(actor);
        Assert.False(actor.IsAdmin);
        Assert.True((await ResolveAsync(await PrincipalAsync("kim")))!.IsAdmin);
        Assert.Null(await ResolveAsync(new ClaimsPrincipal(new ClaimsIdentity())));
        Assert.Equal("kim", admin.UserName);
    }

    [Fact]
    public async Task Disabled_or_restamped_account_no_longer_resolves()
    {
        var (admin, _) = await _server.UserAsync();
        await _server.UserAsync("park", Roles.Viewer);
        var park = await PrincipalAsync("park");
        var kim = await PrincipalAsync("kim");
        var parkId = park.FindFirstValue(ClaimTypes.NameIdentifier)!;

        await _server.WithAsync<UserAdminService>(u => u.SetDisabledAsync(parkId, true, admin.UserName));
        await _server.WithAsync<UserManager<AdminUser>>(async u => await u.UpdateSecurityStampAsync((await u.FindByNameAsync("kim"))!));

        Assert.Null(await ResolveAsync(park));
        Assert.Null(await ResolveAsync(kim));
        Assert.NotNull(await ResolveAsync(await PrincipalAsync("kim")));
    }

    [Fact]
    public async Task Open_screen_signs_out_after_thirty_minutes_without_input()
    {
        await _server.UserAsync();
        var principal = await PrincipalAsync("kim");
        var idle = new CircuitIdleTracker(_server.Time);
        var provider = new AdminAuthenticationStateProvider(NullLoggerFactory.Instance, _server.App.Services.GetRequiredService<IServiceScopeFactory>(), idle,
            _server.App.Services.GetRequiredService<ServerOptions>());

        _server.Time.Advance(TimeSpan.FromMinutes(29));
        Assert.True(await provider.IsValidAsync(principal, CancellationToken.None));
        idle.Touch();
        _server.Time.Advance(TimeSpan.FromMinutes(29));
        Assert.True(await provider.IsValidAsync(principal, CancellationToken.None));
        _server.Time.Advance(TimeSpan.FromMinutes(1));
        Assert.False(await provider.IsValidAsync(principal, CancellationToken.None));
        ((IDisposable)provider).Dispose();
    }
}
