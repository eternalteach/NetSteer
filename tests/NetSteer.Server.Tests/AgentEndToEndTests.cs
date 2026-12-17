using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Builder;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using NetSteer.Contracts.Agent;
using NetSteer.Contracts.Signing;
using NetSteer.Core.Configuration;
using NetSteer.Server.Admin;
using NetSteer.Server.Agent;
using NetSteer.Server.Data;
using NetSteer.Server.Hosting;
using NetSteer.Server.Tests.Support;
using NetSteer.Service.Agent;

namespace NetSteer.Server.Tests;

/// <summary>
/// 서버 → 에이전트 끝까지: 실제 Kestrel(상호 TLS, 자체 서명 서버 인증서)에 실제 에이전트 코드가 등록 → 승인 → 체크인 → 정책 받기까지 오간다.
/// </summary>
public sealed class AgentEndToEndTests : IAsyncLifetime, IDisposable
{
    private readonly string _directory = Path.Combine(Path.GetTempPath(), "netsteer-e2e-" + Guid.NewGuid().ToString("N"));
    private readonly ECDsa _adminKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly MemoryDeviceIdentity _identity = new();
    private readonly RecordingHost _host = new();
    private readonly List<string> _log = [];
    private WebApplication _app = null!;
    private int _agentPort;

    public async Task InitializeAsync()
    {
        _agentPort = FreePort();
        var builder = ServerHost.CreateBuilder([], o =>
        {
            o.DataDirectory = _directory;
            o.AgentApi.Port = _agentPort;
            o.AdminSite.Port = FreePort();
        });
        _app = ServerHost.Build(builder);
        await ServerHost.InitializeAsync(_app);
        await _app.StartAsync();
        await WithAsync<GroupService>(g => g.CreateAsync(Flows.Group, "팀 A", null, Flows.Admin));
        await WithAsync<SigningKeyService>(k => k.AddAsync("관리자 PC 1", TrustedKey.FromPublicKey(_adminKey).PublicKeySpki, Flows.Admin));
        _host.Keys = new TrustedKeys([TrustedKey.FromPublicKey(_adminKey)], []);
    }

    public async Task DisposeAsync()
    {
        await _app.StopAsync();
        await _app.DisposeAsync();
    }

    public void Dispose()
    {
        _adminKey.Dispose();
        _identity.Dispose();
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        Directory.Delete(_directory, recursive: true);
    }

    private string Fingerprint => _app.Services.GetRequiredService<ServerCertificate>().Fingerprint;

    private ServerConnection Connect(string? pin = null) => new(new Uri($"https://localhost:{_agentPort}"), ServerTrust.Pinned(pin ?? Fingerprint));

    private AgentLoop Agent(IAgentApi api) =>
        new(api, _identity, _host, new AgentFiles(_directory), TimeProvider.System, _log.Add, "E2E-PC", "1.0.0");

    [Fact]
    public async Task Agent_enrolls_is_approved_checks_in_over_mutual_tls_and_receives_the_policy()
    {
        using var server = Connect();
        var agent = Agent(server);
        File.WriteAllText(new AgentFiles(_directory).TokenPath, await TokenAsync());

        await agent.RunOnceAsync(CancellationToken.None);
        var deviceId = new AgentFiles(_directory).LoadState().DeviceId!.Value;
        await agent.RunOnceAsync(CancellationToken.None);
        Assert.Equal(EnrollState.Pending, (await DeviceAsync(deviceId)).State);

        await WithAsync<EnrollmentService>(e => e.ApproveAsync(deviceId, Flows.Admin));
        await agent.RunOnceAsync(CancellationToken.None);
        var firstSeen = (await DeviceAsync(deviceId)).LastSeenAt;

        var draft = await WithAsync<PolicyReleaseService, PolicyDraft>(p => p.PrepareAsync(Flows.Group, Flows.Settings(), new PolicyLocks(), new ProtectedAdditions(), Flows.Admin));
        var envelope = EnvelopeSigner.Sign(SigningRequests.ReadPolicy(draft.PayloadJson), _adminKey);
        await WithAsync<PolicyReleaseService, PolicyRelease>(p => p.UploadAsync(Flows.Group, envelope.ToJson(), Flows.Admin));
        await agent.RunOnceAsync(CancellationToken.None);

        Assert.NotNull(firstSeen);
        var delivered = Assert.Single(_host.Delivered);
        var verified = SignatureVerifier.VerifyPolicy(delivered, _host.Keys, Flows.Group, 0);
        Assert.True(verified.Ok, verified.Failure.ToString());
        Assert.Equal(1, verified.Value!.Version);
        var device = await DeviceAsync(deviceId);
        Assert.Equal(EnrollState.Approved, device.State);
        Assert.Equal("E2E-PC", device.Name);
        Assert.Equal("1.0.0", AgentJson.Parse<StatusReport>(device.LatestReportJson!).AgentVersion);
    }

    [Fact]
    public async Task Agent_does_not_talk_to_a_server_whose_key_differs_from_the_pin()
    {
        using var wrong = Connect(new string('0', 64));
        var agent = Agent(wrong);
        File.WriteAllText(new AgentFiles(_directory).TokenPath, await TokenAsync());

        await Assert.ThrowsAsync<HttpRequestException>(() => agent.RunOnceAsync(CancellationToken.None));
        await agent.TickAsync(CancellationToken.None);

        Assert.Equal(0, await DbAsync(db => db.Devices.CountAsync()));
        Assert.True(File.Exists(new AgentFiles(_directory).TokenPath));
        Assert.Contains(_log, l => l.Contains("서버에 닿지 못해", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Revoked_pc_is_refused_at_check_in_over_real_tls()
    {
        using var server = Connect();
        var agent = Agent(server);
        File.WriteAllText(new AgentFiles(_directory).TokenPath, await TokenAsync());
        await agent.RunOnceAsync(CancellationToken.None);
        var deviceId = new AgentFiles(_directory).LoadState().DeviceId!.Value;
        await WithAsync<EnrollmentService>(e => e.ApproveAsync(deviceId, Flows.Admin));
        await agent.RunOnceAsync(CancellationToken.None);

        await WithAsync<EnrollmentService>(e => e.RevokeDeviceAsync(deviceId, Flows.Admin));
        var ex = await Assert.ThrowsAsync<AgentApiException>(() => agent.RunOnceAsync(CancellationToken.None));

        Assert.Equal(HttpStatusCode.Unauthorized, ex.Status);
    }

    private async Task<string> TokenAsync() =>
        (await WithAsync<EnrollmentService, (string Token, EnrollmentToken Record)>(e => e.CreateTokenAsync(Flows.Group, EnrollmentService.DefaultTokenLifetime, 1, Flows.Admin))).Token;

    private Task<Device> DeviceAsync(Guid id) => DbAsync(db => db.Devices.AsNoTracking().SingleAsync(d => d.Id == id));

    private Task<T> DbAsync<T>(Func<ServerDb, Task<T>> action) => WithAsync(action);

    private async Task<T> WithAsync<TService, T>(Func<TService, Task<T>> action)
        where TService : notnull
    {
        await using var scope = _app.Services.CreateAsyncScope();
        return await action(scope.ServiceProvider.GetRequiredService<TService>());
    }

    private async Task WithAsync<TService>(Func<TService, Task> action)
        where TService : notnull
    {
        await using var scope = _app.Services.CreateAsyncScope();
        await action(scope.ServiceProvider.GetRequiredService<TService>());
    }

    private static int FreePort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    /// <summary>받은 정책만 남기는 PC 서비스 자리. 정책 적용 경로는 NetSteer.Tests의 에이전트 시험이 본다.</summary>
    private sealed class RecordingHost : IAgentHost
    {
        public List<SignedEnvelope> Delivered { get; } = [];

        public string? Group => Flows.Group;

        public TrustedKeys Keys { get; set; } = new([], []);

        public AgentSnapshot Snapshot() => new() { PolicyVersion = Delivered.Count };

        public void PolicyDelivered(SignedEnvelope envelope) => Delivered.Add(envelope);

        public Task<CommandOutcome> ReapplyAsync(CancellationToken cancellationToken) => Task.FromResult(new CommandOutcome(true, null));

        public Task<CommandOutcome> ResetToDefaultsAsync(CancellationToken cancellationToken) => Task.FromResult(new CommandOutcome(true, null));

        public IReadOnlyList<DiagnosticResult> Diagnose() => [];
    }
}
