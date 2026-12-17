using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using NetSteer.Contracts.Agent;
using NetSteer.Server.Data;
using NetSteer.Server.Hosting;

namespace NetSteer.Server.Tests.Support;

/// <summary>
/// 실제 조립(ServerHost)을 TestServer 위에 띄운다. 데이터는 임시 폴더의 SQLite 파일.
/// 연결 정보(포트, 상대 주소, 클라이언트 인증서)는 테스트 헤더로 채운다. 실제 TLS는 끝까지 시험(AgentEndToEndTests)이 본다.
/// </summary>
public sealed class ServerFixture : IAsyncDisposable
{
    public const int AgentPort = 8443;
    public const int AdminPort = 9443;

    private ServerFixture(string directory, ManualTime time, WebApplication app)
    {
        Directory = directory;
        Time = time;
        App = app;
        Client = app.GetTestClient();
    }

    public string Directory { get; }

    public ManualTime Time { get; }

    public WebApplication App { get; }

    public HttpClient Client { get; }

    public static async Task<ServerFixture> StartAsync(Action<ServerOptions>? configure = null, Action<WebApplicationBuilder>? setup = null)
    {
        var directory = Path.Combine(Path.GetTempPath(), "netsteer-server-" + Guid.NewGuid().ToString("N"));
        var time = new ManualTime(new DateTimeOffset(2026, 12, 17, 3, 0, 0, TimeSpan.Zero));
        var builder = ServerHost.CreateBuilder([], o =>
        {
            o.DataDirectory = directory;
            o.AgentApi.Port = AgentPort;
            o.AdminSite.Port = AdminPort;
            configure?.Invoke(o);
        });
        builder.WebHost.UseTestServer();
        builder.Services.AddSingleton<TimeProvider>(time);
        setup?.Invoke(builder);
        var app = ServerHost.Build(builder, a => a.Use(FillConnection));
        await ServerHost.InitializeAsync(app);
        await app.StartAsync();
        return new ServerFixture(directory, time, app);
    }

    public async Task<T> WithAsync<TService, T>(Func<TService, Task<T>> action)
        where TService : notnull
    {
        await using var scope = App.Services.CreateAsyncScope();
        return await action(scope.ServiceProvider.GetRequiredService<TService>());
    }

    public async Task WithAsync<TService>(Func<TService, Task> action)
        where TService : notnull
    {
        await using var scope = App.Services.CreateAsyncScope();
        await action(scope.ServiceProvider.GetRequiredService<TService>());
    }

    public Task<T> DbAsync<T>(Func<ServerDb, Task<T>> action) => WithAsync(action);

    public async Task<HttpResponseMessage> PostAsync(string path, string json, X509Certificate2? certificate = null, int port = AgentPort, string remote = "10.0.0.5")
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, path) { Content = new StringContent(json, Encoding.UTF8, "application/json") };
        Mark(request, certificate, port, remote);
        return await Client.SendAsync(request);
    }

    public async Task<HttpResponseMessage> GetAsync(string path, int port, string remote)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, path);
        Mark(request, null, port, remote);
        return await Client.SendAsync(request);
    }

    public async Task<T> AgentAsync<T>(string path, object body, X509Certificate2? certificate = null)
    {
        using var response = await PostAsync(path, AgentJson.Serialize(body), certificate);
        var text = await response.Content.ReadAsStringAsync();
        Assert.True(response.IsSuccessStatusCode, $"{path}: {(int)response.StatusCode} {text}");
        return AgentJson.Parse<T>(text);
    }

    public async ValueTask DisposeAsync()
    {
        Client.Dispose();
        await App.StopAsync();
        await App.DisposeAsync();
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        try
        {
            System.IO.Directory.Delete(Directory, true);
        }
        catch (IOException)
        {
            // 임시 폴더 정리 실패는 시험 결과와 무관하다.
        }
    }

    private static void Mark(HttpRequestMessage request, X509Certificate2? certificate, int port, string remote)
    {
        request.Headers.Add("X-Test-Port", port.ToString(System.Globalization.CultureInfo.InvariantCulture));
        request.Headers.Add("X-Test-Remote", remote);
        if (certificate is not null)
        {
            request.Headers.Add("X-Test-Cert", Convert.ToBase64String(certificate.RawData));
        }

        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
    }

    private static Task FillConnection(HttpContext context, Func<Task> next)
    {
        var headers = context.Request.Headers;
        if (int.TryParse(headers["X-Test-Port"], out var port))
        {
            context.Connection.LocalPort = port;
        }

        if (IPAddress.TryParse(headers["X-Test-Remote"], out var remote))
        {
            context.Connection.RemoteIpAddress = remote;
        }

        if (headers["X-Test-Cert"].ToString() is { Length: > 0 } cert)
        {
            context.Connection.ClientCertificate = X509CertificateLoader.LoadCertificate(Convert.FromBase64String(cert));
        }

        return next();
    }
}
