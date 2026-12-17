using System.Security.Claims;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Authorization;
using NetSteer.Server.Admin;
using NetSteer.Server.Auth;

namespace NetSteer.Server.Web;

/// <summary>
/// 관리 화면 페이지의 바탕. 읽기와 쓰기마다 서비스 범위를 새로 만든다(대화형 화면은 오래 열려 있어 DbContext를 오래 쥐지 않는다).
/// 바꾸는 작업은 매번 데이터베이스에서 계정을 다시 확인하고 <see cref="AdminActions"/>로만 한다. 거부 사유(<see cref="RejectedException"/>)만
/// 화면에 보여주고, 그 밖의 예외는 그대로 올린다.
/// </summary>
public abstract class AdminPage : ComponentBase
{
    public const string SessionEnded = "로그인이 끝났습니다. 다시 로그인하세요.";

    [Inject]
    protected IServiceScopeFactory Scopes { get; set; } = default!;

    [Inject]
    protected TimeProvider Time { get; set; } = default!;

    [CascadingParameter]
    private Task<AuthenticationState>? AuthenticationState { get; set; }

    protected AdminActor? Actor { get; private set; }

    /// <summary>쓰는 작업 버튼을 보여줄지. 서버(AdminActions)에서도 따로 막는다.</summary>
    protected bool CanEdit => Actor?.IsAdmin == true;

    protected string? Error { get; set; }

    protected IReadOnlyList<string> Details { get; set; } = [];

    protected string? Done { get; set; }

    protected bool Busy { get; private set; }

    /// <summary>중요한 작업 직전에 받는 인증 앱 코드. 한 번 쓰면 비운다(같은 코드는 다시 받지 않는다).</summary>
    protected string? Code { get; set; }

    protected DateTimeOffset Now => Time.GetUtcNow();

    protected override async Task OnInitializedAsync()
    {
        var user = await UserAsync().ConfigureAwait(false);
        Actor = await UseAsync<ActorResolver, AdminActor?>(r => r.ResolveAsync(user)).ConfigureAwait(false);
        await LoadAsync().ConfigureAwait(false);
    }

    /// <summary>화면 값을 읽는다. 작업 뒤에도 다시 부른다.</summary>
    protected virtual Task LoadAsync() => Task.CompletedTask;

    protected Task<T> QueryAsync<T>(Func<AdminQueries, Task<T>> query) => UseAsync(query);

    protected async Task<T> UseAsync<TService, T>(Func<TService, Task<T>> use)
        where TService : notnull
    {
        ArgumentNullException.ThrowIfNull(use);
        await using var scope = Scopes.CreateAsyncScope();
        return await use(scope.ServiceProvider.GetRequiredService<TService>()).ConfigureAwait(false);
    }

    protected Task<T> UseAsync<T>(Func<AdminQueries, Task<T>> use) => UseAsync<AdminQueries, T>(use);

    /// <summary>바꾸는 작업 하나. 성공하면 <paramref name="done"/>을 보여주고 화면 값을 다시 읽는다.</summary>
    protected async Task<bool> ActAsync(Func<AdminActions, AdminActor, Task> action, string done)
    {
        ArgumentNullException.ThrowIfNull(action);
        Error = null;
        Details = [];
        Done = null;
        Busy = true;
        var ok = false;
        try
        {
            await using (var scope = Scopes.CreateAsyncScope())
            {
                var actor = await scope.ServiceProvider.GetRequiredService<ActorResolver>().ResolveAsync(await UserAsync().ConfigureAwait(false)).ConfigureAwait(false);
                if (actor is null)
                {
                    Error = SessionEnded;
                    return false;
                }

                Actor = actor;
                await action(scope.ServiceProvider.GetRequiredService<AdminActions>(), actor).ConfigureAwait(false);
            }

            Done = done;
            ok = true;
        }
        catch (RejectedException ex)
        {
            Error = ex.Message;
            Details = ex.Details;
        }
        finally
        {
            Code = null;
            Busy = false;
        }

        await LoadAsync().ConfigureAwait(false);
        return ok;
    }

    protected void Show(string? error, IReadOnlyList<string>? details = null)
    {
        Error = error;
        Details = details ?? [];
        Done = null;
    }

    private async Task<ClaimsPrincipal> UserAsync() =>
        AuthenticationState is null ? new ClaimsPrincipal() : (await AuthenticationState.ConfigureAwait(false)).User;
}
