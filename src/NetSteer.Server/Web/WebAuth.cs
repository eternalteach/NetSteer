using System.Security.Claims;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.Components.Server;
using Microsoft.AspNetCore.Components.Server.Circuits;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;
using NetSteer.Server.Auth;
using NetSteer.Server.Data;
using NetSteer.Server.Hosting;

namespace NetSteer.Server.Web;

/// <summary>
/// 지금 화면을 쓰는 사람을 데이터베이스에서 다시 확인한다: 계정이 있고, 비활성화·잠금이 아니고, 쿠키를 받은 뒤 보안 스탬프가
/// 바뀌지 않았어야 한다(비밀번호·역할·비활성화가 바뀌면 스탬프가 바뀐다). 관리자 여부도 쿠키가 아니라 지금 역할로 정한다.
/// 웹 화면의 바꾸는 작업은 매번 이 값으로 한다.
/// </summary>
public sealed class ActorResolver(UserManager<AdminUser> users, LoginService login, IOptions<IdentityOptions> identity)
{
    public async Task<AdminActor?> ResolveAsync(ClaimsPrincipal? principal)
    {
        var claimed = AdminActor.From(principal);
        if (claimed is null)
        {
            return null;
        }

        var user = await users.FindByIdAsync(claimed.UserId).ConfigureAwait(false);
        if (user is null || user.Disabled || login.IsLockedOut(user))
        {
            return null;
        }

        var stamp = principal!.FindFirstValue(identity.Value.ClaimsIdentity.SecurityStampClaimType);
        if (stamp is null || !string.Equals(stamp, await users.GetSecurityStampAsync(user).ConfigureAwait(false), StringComparison.Ordinal))
        {
            return null;
        }

        return new AdminActor(user.Id, user.UserName!, await users.IsInRoleAsync(user, Roles.Admin).ConfigureAwait(false));
    }
}

/// <summary>
/// 대화형 화면(회로)의 마지막 입력 시각. 화면 안에서는 HTTP 요청이 없어 쿠키 만료만으로는 유휴 로그아웃이 되지 않으므로
/// 회로로 들어오는 입력을 센다.
/// </summary>
public sealed class CircuitIdleTracker : CircuitHandler
{
    private readonly TimeProvider _time;
    private long _lastTicks;

    public CircuitIdleTracker(TimeProvider time)
    {
        ArgumentNullException.ThrowIfNull(time);
        _time = time;
        Touch();
    }

    public TimeSpan IdleFor => _time.GetUtcNow() - new DateTimeOffset(Interlocked.Read(ref _lastTicks), TimeSpan.Zero);

    public void Touch() => Interlocked.Exchange(ref _lastTicks, _time.GetUtcNow().UtcTicks);

    public override Func<CircuitInboundActivityContext, Task> CreateInboundActivityHandler(Func<CircuitInboundActivityContext, Task> next) =>
        context =>
        {
            Touch();
            return next(context);
        };
}

/// <summary>
/// 열린 화면을 1분마다 다시 확인한다. 계정이 비활성화되거나 잠기거나 스탬프가 바뀌었거나, 30분 동안 입력이 없으면 로그아웃 상태로 바꾼다
/// (화면은 로그인 페이지로 간다).
/// </summary>
public sealed class AdminAuthenticationStateProvider(
    ILoggerFactory loggers, IServiceScopeFactory scopes, CircuitIdleTracker idle, ServerOptions options)
    : RevalidatingServerAuthenticationStateProvider(loggers)
{
    protected override TimeSpan RevalidationInterval => TimeSpan.FromMinutes(1);

    internal async Task<bool> IsValidAsync(ClaimsPrincipal principal, CancellationToken cancellationToken)
    {
        if (idle.IdleFor >= ServerHost.IdleTimeout(options))
        {
            return false;
        }

        await using var scope = scopes.CreateAsyncScope();
        cancellationToken.ThrowIfCancellationRequested();
        return await scope.ServiceProvider.GetRequiredService<ActorResolver>().ResolveAsync(principal).ConfigureAwait(false) is not null;
    }

    protected override Task<bool> ValidateAuthenticationStateAsync(AuthenticationState authenticationState, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(authenticationState);
        return IsValidAsync(authenticationState.User, cancellationToken);
    }
}
