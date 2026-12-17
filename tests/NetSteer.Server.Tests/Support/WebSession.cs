using System.Net;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.TestHost;

namespace NetSteer.Server.Tests.Support;

/// <summary>
/// 관리 화면을 브라우저처럼 쓴다: https 주소, 쿠키 보관, 리다이렉트는 따라가지 않는다(어디로 보내는지 본다).
/// 화면의 대화형 부분(SignalR)은 열지 않고, 서버가 먼저 그려 보내는 HTML만 본다.
/// </summary>
public sealed partial class WebSession : IDisposable
{
    private static readonly Uri Base = new("https://netsteer.test/");
    private readonly HttpClient _client;

    public WebSession(ServerFixture server, string remote = "127.0.0.1")
    {
        ArgumentNullException.ThrowIfNull(server);
        _client = new HttpClient(server.App.GetTestServer().CreateHandler()) { BaseAddress = Base };
        Remote = remote;
    }

    public CookieContainer Cookies { get; } = new();

    public string Remote { get; set; }

    /// <summary>마지막 응답의 Set-Cookie 줄(속성 확인용).</summary>
    public IReadOnlyList<string> LastSetCookies { get; private set; } = [];

    public async Task<HttpResponseMessage> GetAsync(string path)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, path);
        return await SendAsync(request);
    }

    public async Task<string> PageAsync(string path)
    {
        using var response = await GetAsync(path);
        var html = await response.Content.ReadAsStringAsync();
        Assert.True(response.StatusCode == HttpStatusCode.OK, $"{path}: {(int)response.StatusCode} {response.Headers.Location}");
        return WebUtility.HtmlDecode(html);
    }

    public async Task<HttpResponseMessage> PostFormAsync(string path, IEnumerable<KeyValuePair<string, string>> fields)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, path) { Content = new FormUrlEncodedContent(fields) };
        return await SendAsync(request);
    }

    /// <summary>로그인 화면의 폼으로 로그인한다. 성공하면 리다이렉트 응답이다.</summary>
    public async Task<HttpResponseMessage> SignInAsync(string user, string password, string? code)
    {
        var html = await PageAsync("/login");
        return await PostFormAsync("/login",
        [
            new("_handler", "login"),
            new("__RequestVerificationToken", Token(html)),
            new("Form.UserName", user),
            new("Form.Password", password),
            new("Form.Code", code ?? string.Empty),
        ]);
    }

    public async Task SignInOrFailAsync(string user, string password, string code)
    {
        using var response = await SignInAsync(user, password, code);
        Assert.True(response.StatusCode is HttpStatusCode.Redirect or HttpStatusCode.Found or HttpStatusCode.SeeOther,
            $"로그인: {(int)response.StatusCode} {await response.Content.ReadAsStringAsync()}");
        Assert.NotNull(Cookies.GetCookies(Base)[Hosting.ServerHost.AuthCookie]);
    }

    /// <summary>화면에 심긴 위조 방지 토큰.</summary>
    public static string Token(string html)
    {
        var match = TokenPattern().Match(html);
        Assert.True(match.Success, "위조 방지 토큰이 없습니다.");
        return WebUtility.HtmlDecode(match.Groups[1].Value);
    }

    public void Dispose() => _client.Dispose();

    private async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request)
    {
        request.Headers.Add("X-Test-Port", ServerFixture.AdminPort.ToString(System.Globalization.CultureInfo.InvariantCulture));
        request.Headers.Add("X-Test-Remote", Remote);
        var uri = new Uri(Base, request.RequestUri!);
        var cookie = Cookies.GetCookieHeader(uri);
        if (cookie.Length > 0)
        {
            request.Headers.Add("Cookie", cookie);
        }

        var response = await _client.SendAsync(request);
        LastSetCookies = response.Headers.TryGetValues("Set-Cookie", out var lines) ? [.. lines] : [];
        foreach (var line in LastSetCookies)
        {
            Cookies.SetCookies(uri, line);
        }

        return response;
    }

    [GeneratedRegex("name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"")]
    private static partial Regex TokenPattern();
}
