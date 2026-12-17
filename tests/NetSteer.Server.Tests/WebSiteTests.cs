using System.Net;
using Microsoft.EntityFrameworkCore;
using NetSteer.Server.Admin;
using NetSteer.Server.Auth;
using NetSteer.Server.Data;
using NetSteer.Server.Hosting;
using NetSteer.Server.Tests.Support;

namespace NetSteer.Server.Tests;

/// <summary>설계 "웹 화면 보호"를 HTTP로 확인한다: 로그인 강제, 쿠키 속성, 위조 방지, 30분 유휴, 비활성화, 보기 전용, 보안 헤더.</summary>
public sealed class WebSiteTests : IAsyncLifetime
{
    private ServerFixture _server = null!;

    public async Task InitializeAsync() => _server = await ServerFixture.StartAsync();

    public async Task DisposeAsync() => await _server.DisposeAsync();

    [Theory]
    [InlineData("/")]
    [InlineData("/devices")]
    [InlineData("/groups/team-a")]
    [InlineData("/enrollment")]
    [InlineData("/audit")]
    [InlineData("/users")]
    [InlineData("/session/ping")]
    [InlineData("/download/draft/team-a")]
    public async Task Screens_need_a_sign_in(string path)
    {
        using var web = new WebSession(_server);
        using var response = await web.GetAsync(path);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.StartsWith("https://netsteer.test/login", response.Headers.Location!.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Sign_in_sets_a_strict_http_only_secure_cookie_and_opens_the_dashboard()
    {
        var (_, key) = await _server.UserAsync();
        using var web = new WebSession(_server);

        using var response = await web.SignInAsync("kim", Accounts.Password, _server.Code(key));

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        var cookie = Assert.Single(web.LastSetCookies, c => c.StartsWith(ServerHost.AuthCookie + "=", StringComparison.Ordinal));
        Assert.Contains("httponly", cookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("secure", cookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("samesite=strict", cookie, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("expires", cookie, StringComparison.OrdinalIgnoreCase);
        var html = await web.PageAsync("/");
        Assert.Contains("id=\"card-total\"", html, StringComparison.Ordinal);
        Assert.Contains("kim", html, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Wrong_code_stays_on_the_login_screen_with_a_message()
    {
        var (_, key) = await _server.UserAsync();
        using var web = new WebSession(_server);

        using var response = await web.SignInAsync("kim", Accounts.Password, Accounts.WrongCode(_server.Code(key)));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Null(web.Cookies.GetCookies(new Uri("https://netsteer.test/"))[ServerHost.AuthCookie]);
        Assert.Contains("notice error", await response.Content.ReadAsStringAsync(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Return_address_outside_the_site_goes_home_instead()
    {
        var (_, key) = await _server.UserAsync();
        using var web = new WebSession(_server);
        var html = await web.PageAsync("/login?ReturnUrl=%2F%2Fevil.example%2F");

        using var response = await web.PostFormAsync("/login?ReturnUrl=%2F%2Fevil.example%2F",
        [
            new("_handler", "login"), new("__RequestVerificationToken", WebSession.Token(html)),
            new("Form.UserName", "kim"), new("Form.Password", Accounts.Password), new("Form.Code", _server.Code(key)),
        ]);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Equal("https://netsteer.test/", response.Headers.Location!.ToString());
    }

    [Fact]
    public async Task Forms_without_the_anti_forgery_token_are_refused()
    {
        var (_, key) = await _server.UserAsync();
        using var web = new WebSession(_server);
        await web.SignInOrFailAsync("kim", Accounts.Password, _server.Code(key));

        using var logout = await web.PostFormAsync("/logout", [new("idle", "0")]);
        using var login = await web.PostFormAsync("/login", [new("_handler", "login"), new("Form.UserName", "kim")]);

        Assert.Equal(HttpStatusCode.BadRequest, logout.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, login.StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await web.GetAsync("/")).StatusCode);
    }

    [Fact]
    public async Task Logout_ends_the_session_and_says_why_when_idle()
    {
        var (_, key) = await _server.UserAsync();
        using var web = new WebSession(_server);
        await web.SignInOrFailAsync("kim", Accounts.Password, _server.Code(key));
        var html = await web.PageAsync("/");

        using var response = await web.PostFormAsync("/logout", [new("__RequestVerificationToken", WebSession.Token(html)), new("idle", "1")]);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Equal("/login?idle=1", response.Headers.Location!.ToString());
        using var after = await web.GetAsync("/");
        Assert.Equal(HttpStatusCode.Redirect, after.StatusCode);
        Assert.Contains("30분 동안 입력이 없어", await web.PageAsync("/login?idle=1"), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Thirty_idle_minutes_sign_out_but_activity_keeps_the_session()
    {
        var (_, key) = await _server.UserAsync();
        using var web = new WebSession(_server);
        await web.SignInOrFailAsync("kim", Accounts.Password, _server.Code(key));

        // 20분마다 쓰면(화면은 5분마다 알린다) 이어진다.
        for (var i = 0; i < 3; i++)
        {
            _server.Time.Advance(TimeSpan.FromMinutes(20));
            using var ping = await web.GetAsync("/session/ping");
            Assert.Equal(HttpStatusCode.NoContent, ping.StatusCode);
        }

        _server.Time.Advance(TimeSpan.FromMinutes(31));
        using var idle = await web.GetAsync("/");
        Assert.Equal(HttpStatusCode.Redirect, idle.StatusCode);
    }

    [Fact]
    public async Task Disabled_account_is_dropped_within_a_minute()
    {
        var (_, key) = await _server.UserAsync();
        var (admin, _) = await _server.UserAsync("lee");
        using var web = new WebSession(_server);
        await web.SignInOrFailAsync("kim", Accounts.Password, _server.Code(key));
        var kim = (await _server.WithAsync<UserAdminService, IReadOnlyList<UserRow>>(u => u.ListAsync())).Single(u => u.UserName == "kim");

        await _server.WithAsync<UserAdminService>(u => u.SetDisabledAsync(kim.Id, true, admin.UserName));
        _server.Time.Advance(TimeSpan.FromMinutes(1) + TimeSpan.FromSeconds(1));

        using var response = await web.GetAsync("/");
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.StartsWith("https://netsteer.test/login", response.Headers.Location!.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Viewer_sees_the_screens_without_any_change_buttons()
    {
        var (actor, adminKey) = await _server.UserAsync();
        var (_, viewerKey) = await _server.UserAsync("park", Roles.Viewer);
        await _server.WithAsync<AdminActions>(a => a.CreateGroupAsync(actor, "team-a", "A팀", null));
        using var admin = new WebSession(_server);
        using var viewer = new WebSession(_server);
        await admin.SignInOrFailAsync("kim", Accounts.Password, _server.Code(adminKey));
        await viewer.SignInOrFailAsync("park", Accounts.Password, _server.Code(viewerKey));

        foreach (var (path, button) in new[] { ("/enrollment", "토큰 만들기"), ("/users", "만들기</button>"), ("/groups", "그룹 만들기"), ("/groups/team-a", "배포 준비(버전") })
        {
            Assert.Contains(button, await admin.PageAsync(path), StringComparison.Ordinal);
            var seen = await viewer.PageAsync(path);
            Assert.False(seen.Contains(button, StringComparison.Ordinal), $"{path}: {button}");
        }
    }

    [Fact]
    public async Task New_enrollment_token_is_not_in_any_later_page()
    {
        var (actor, key) = await _server.UserAsync();
        await _server.WithAsync<AdminActions>(a => a.CreateGroupAsync(actor, "team-a", "A팀", null));
        var (token, _) = await _server.WithAsync<AdminActions, (string, EnrollmentToken)>(a => a.CreateTokenAsync(actor, _server.NextCode(key), "team-a", TimeSpan.FromHours(1), 1));
        using var web = new WebSession(_server);
        await web.SignInOrFailAsync("kim", Accounts.Password, _server.NextCode(key));

        var html = await web.PageAsync("/enrollment");

        Assert.Contains("id=\"tokens\"", html, StringComparison.Ordinal);
        Assert.DoesNotContain(token, html, StringComparison.Ordinal);
        Assert.Contains("쓸 수 있음", html, StringComparison.Ordinal);
    }

    [Fact]
    public async Task First_admin_page_closes_once_an_account_exists()
    {
        using var web = new WebSession(_server);
        Assert.Contains("설치 코드", await web.PageAsync("/setup"), StringComparison.Ordinal);
        Assert.Contains("첫 관리자 만들기", await web.PageAsync("/login"), StringComparison.Ordinal);

        await _server.UserAsync();

        var closed = await web.PageAsync("/setup");
        Assert.DoesNotContain("설치 코드", closed, StringComparison.Ordinal);
        Assert.DoesNotContain("첫 관리자 만들기", await web.PageAsync("/login"), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Admin_site_sends_protective_headers()
    {
        using var web = new WebSession(_server);
        using var response = await web.GetAsync("/login");

        Assert.Equal("DENY", string.Join(",", response.Headers.GetValues("X-Frame-Options")));
        Assert.Equal("nosniff", string.Join(",", response.Headers.GetValues("X-Content-Type-Options")));
        Assert.Contains("frame-ancestors 'none'", string.Join(",", response.Headers.GetValues("Content-Security-Policy")), StringComparison.Ordinal);
        Assert.Equal("no-referrer", string.Join(",", response.Headers.GetValues("Referrer-Policy")));
        Assert.Contains("no-store", response.Headers.CacheControl!.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Draft_download_is_the_exact_bytes_to_sign()
    {
        var (actor, key) = await _server.UserAsync();
        await _server.WithAsync<AdminActions>(a => a.CreateGroupAsync(actor, "team-a", "A팀", null));
        await _server.WithAsync<AdminActions>(a => a.PreparePolicyAsync(actor, "team-a", new Core.Configuration.NetSteerConfig(), new Core.Configuration.PolicyLocks(), new Contracts.Signing.ProtectedAdditions()));
        var draft = await _server.WithAsync<AdminQueries, PolicyDraft?>(q => q.DraftAsync("team-a"));
        using var web = new WebSession(_server);
        await web.SignInOrFailAsync("kim", Accounts.Password, _server.Code(key));

        using var response = await web.GetAsync("/download/draft/team-a");
        using var missing = await web.GetAsync("/download/draft/team-b");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(System.Text.Encoding.UTF8.GetBytes(draft!.PayloadJson), await response.Content.ReadAsByteArrayAsync());
        Assert.Equal("team-a-v1.json", response.Content.Headers.ContentDisposition!.FileNameStar ?? response.Content.Headers.ContentDisposition.FileName);
        Assert.Equal(HttpStatusCode.NotFound, missing.StatusCode);
    }
}
