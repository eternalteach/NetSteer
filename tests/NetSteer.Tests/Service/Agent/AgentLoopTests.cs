using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using NetSteer.Contracts.Agent;
using NetSteer.Contracts.Signing;
using NetSteer.Core.Configuration;
using NetSteer.Service;
using NetSteer.Service.Agent;
using NetSteer.Tests.Support;

namespace NetSteer.Tests.Service.Agent;

/// <summary>PC 쪽 에이전트: 가짜 서버와 가짜 장치 저장소, 가짜 Windows 위의 실제 서비스 본체.</summary>
public sealed class AgentLoopTests : IAsyncLifetime, IDisposable
{
    private const string Token = "nst_test-token";
    private readonly string _root = Path.Combine(Path.GetTempPath(), "netsteer-tests", Guid.NewGuid().ToString("N"));
    private readonly ECDsa _adminKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly EngineFixture _f = new();
    private readonly MemoryDeviceIdentity _identity = new();
    private readonly List<string> _log = [];
    private FakeAgentApi _api = null!;
    private ServiceLoop _loop = null!;
    private AgentLoop _agent = null!;

    private ServiceFiles Files => new(_root);

    private AgentFiles AgentFiles => new(_root);

    public async Task InitializeAsync()
    {
        Directory.CreateDirectory(Files.KeysDirectory);
        File.WriteAllText(Path.Combine(Files.KeysDirectory, "admin.pub"), Convert.ToBase64String(_adminKey.ExportSubjectPublicKeyInfo()));
        var pc = new NetSteerConfig
        {
            Management = new ManagementSettings { Mode = ManagementMode.Managed, Group = "team-a", ServerUrl = "https://netsteer.corp:8443", ServerPin = new string('a', 64) },
        };
        File.WriteAllText(Files.ConfigPath, ConfigSerializer.Serialize(pc));
        File.WriteAllText(AgentFiles.TokenPath, Token + "\n");
        _api = new FakeAgentApi(() => _f.Time.GetUtcNow());
        var policies = new ServerPolicySource(new PolicyStore(Files.PolicyDirectory));
        _loop = new ServiceLoop(Files, _f.Platform.Services(), _f.Time, _ => throw new InvalidOperationException("서버 모드에서 정책 주소를 쓰면 안 됨"), _log.Add, policies);
        await _loop.StartAsync(CancellationToken.None);
        _agent = new AgentLoop(_api, _identity, new ServiceAgentHost(_loop, policies, new Diagnostics(_f.Platform.Services())), AgentFiles, _f.Time, _log.Add, "DEV-PC-01", "1.0.0");
    }

    public Task DisposeAsync() => Task.CompletedTask;

    public void Dispose()
    {
        _loop.Dispose();
        _api.Dispose();
        _identity.Dispose();
        _adminKey.Dispose();
        _f.Dispose();
        Directory.Delete(_root, recursive: true);
    }

    private async Task EnrollAsync()
    {
        await _agent.RunOnceAsync(CancellationToken.None);
        _api.State = EnrollState.Approved;
        await _agent.RunOnceAsync(CancellationToken.None);
    }

    private SignedEnvelope Policy(long version, string group = "team-a", ECDsa? key = null) =>
        EnvelopeSigner.Sign(new PolicyDocument { Group = group, Version = version, Settings = EngineFixture.LabConfig() }, key ?? _adminKey);

    private SignedEnvelope Command(CommandKind kind, string? device = null, ECDsa? key = null) =>
        EnvelopeSigner.Sign(SigningRequests.CreateCommand(kind, "team-a", [device ?? _api.DeviceId.ToString("D")], _f.Time.GetUtcNow(), TimeSpan.FromMinutes(10)), key ?? _adminKey);

    [Fact]
    public async Task Enrolls_with_the_token_waits_for_approval_then_stores_the_certificate_and_checks_in()
    {
        await _agent.RunOnceAsync(CancellationToken.None);
        var keyName = AgentFiles.LoadState().KeyName!;
        _f.Time.Advance(TimeSpan.FromMinutes(1));
        await _agent.RunOnceAsync(CancellationToken.None);
        _api.State = EnrollState.Approved;
        _f.Time.Advance(TimeSpan.FromMinutes(1));
        await _agent.RunOnceAsync(CancellationToken.None);

        var enroll = Assert.Single(_api.Enrolls);
        Assert.Equal(Token, enroll.Token);
        Assert.Equal("DEV-PC-01", enroll.DeviceName);
        Assert.False(File.Exists(AgentFiles.TokenPath));
        Assert.Equal(2, _api.StatusChecks.Count);
        var state = AgentFiles.LoadState();
        Assert.Equal(_api.DeviceId, state.DeviceId);
        Assert.NotNull(_identity.Find(state.CertificateThumbprint!));
        Assert.Equal(keyName, state.KeyName);
        Assert.Single(_identity.Keys);
        Assert.Equal(state.CertificateThumbprint, Assert.Single(_api.CheckInThumbprints));
        Assert.Equal(_api.DeviceId.ToString("D"), Assert.Single(_api.Reports).DeviceId);
    }

    [Fact]
    public async Task Refused_token_is_not_sent_again_until_a_new_token_is_installed()
    {
        _api.RefuseToken = Token;
        await _agent.RunOnceAsync(CancellationToken.None);
        await _agent.RunOnceAsync(CancellationToken.None);
        File.WriteAllText(AgentFiles.TokenPath, "nst_new");
        await _agent.RunOnceAsync(CancellationToken.None);

        Assert.Equal([Token, "nst_new"], _api.Enrolls.Select(e => e.Token));
        Assert.Equal(_api.DeviceId, AgentFiles.LoadState().DeviceId);
        Assert.Contains(_log, l => l.Contains("거절", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Rejected_enrollment_deletes_the_key_and_needs_a_new_token()
    {
        await _agent.RunOnceAsync(CancellationToken.None);
        _api.State = EnrollState.Rejected;
        await _agent.RunOnceAsync(CancellationToken.None);
        await _agent.RunOnceAsync(CancellationToken.None);

        Assert.Empty(_identity.Keys);
        Assert.Null(AgentFiles.LoadState().DeviceId);
        Assert.Single(_api.Enrolls);
        Assert.Empty(_api.Reports);
    }

    [Fact]
    public async Task Certificate_for_another_device_or_key_is_not_installed()
    {
        await _agent.RunOnceAsync(CancellationToken.None);
        _api.State = EnrollState.Approved;
        using var otherKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var otherCsr = DeviceCertificates.Csr(otherKey);
        _api.TamperCertificate = _ => _api.Issue(otherCsr, _api.DeviceId);
        await Assert.ThrowsAsync<CryptographicException>(() => _agent.RunOnceAsync(CancellationToken.None));
        _api.TamperCertificate = pem => _api.Issue(_api.Enrolls[0].Csr, Guid.NewGuid());
        await Assert.ThrowsAsync<CryptographicException>(() => _agent.RunOnceAsync(CancellationToken.None));

        Assert.Empty(_identity.Certificates);
        Assert.Null(AgentFiles.LoadState().CertificateThumbprint);
    }

    [Fact]
    public async Task Checks_in_every_minute_and_the_report_has_no_wifi_name_ip_or_mac()
    {
        await EnrollAsync();
        var start = _f.Time.GetUtcNow();
        _f.Time.Advance(TimeSpan.FromSeconds(30));
        await _agent.TickAsync(CancellationToken.None);
        var afterHalfMinute = _api.Reports.Count;
        _f.Time.Advance(TimeSpan.FromSeconds(30));
        await _agent.TickAsync(CancellationToken.None);

        Assert.Equal(1, afterHalfMinute);
        Assert.Equal(2, _api.Reports.Count);
        Assert.Equal(TimeSpan.FromSeconds(60), _agent.Interval);
        Assert.True(_agent.LastCheckIn > start);
        var json = AgentJson.Serialize(_api.Reports[^1]);
        foreach (var adapter in _f.Platform.Host.Adapters)
        {
            Assert.DoesNotContain(adapter.Mac.Length > 0 ? adapter.Mac : "\u0000", json, StringComparison.OrdinalIgnoreCase);
            foreach (var address in adapter.Addresses)
            {
                Assert.DoesNotContain(address.Address.ToString(), json, StringComparison.Ordinal);
            }
        }

        Assert.DoesNotContain("HOME-5G", json, StringComparison.Ordinal);
        Assert.DoesNotContain("192.168.", json, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Delivered_policy_goes_through_the_service_policy_path_and_its_version_is_reported()
    {
        await EnrollAsync();
        _api.Responses.Enqueue(new CheckInResponse { Policy = Policy(1) });

        await _agent.RunOnceAsync(CancellationToken.None);
        await _loop.TickAsync(CancellationToken.None);
        await _agent.RunOnceAsync(CancellationToken.None);

        Assert.Single(_f.Platform.RouteTable);
        Assert.Equal(1, _loop.Policy!.Version);
        Assert.Equal(1, _api.Reports[^1].PolicyVersion);
        Assert.Contains(_api.Reports[^1].Rules, r => r.Rule == "실험실");
        Assert.NotNull(new PolicyStore(Files.PolicyDirectory).LoadEnvelopeJson());
    }

    [Fact]
    public async Task Policy_with_a_bad_signature_or_other_group_is_not_applied_and_the_reason_is_reported()
    {
        using var stranger = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        await EnrollAsync();
        _api.Responses.Enqueue(new CheckInResponse { Policy = Policy(1, key: stranger) });
        await _agent.RunOnceAsync(CancellationToken.None);
        await _loop.TickAsync(CancellationToken.None);
        await _agent.RunOnceAsync(CancellationToken.None);
        var unknownKeyReport = _api.Reports[^1];
        _api.Responses.Enqueue(new CheckInResponse { Policy = Policy(1, group: "team-b") });
        await _agent.RunOnceAsync(CancellationToken.None);
        await _loop.TickAsync(CancellationToken.None);
        await _agent.RunOnceAsync(CancellationToken.None);

        Assert.Empty(_f.Platform.RouteTable);
        Assert.Equal(0, _api.Reports[^1].PolicyVersion);
        Assert.Contains(unknownKeyReport.Errors, e => e.Contains(nameof(VerifyFailure.UnknownKey), StringComparison.Ordinal));
        Assert.Contains(_api.Reports[^1].Errors, e => e.Contains(nameof(VerifyFailure.WrongGroup), StringComparison.Ordinal));
    }

    [Fact]
    public async Task Signed_command_runs_once_and_its_result_is_sent_next_time()
    {
        await EnrollAsync();
        var diagnose = Command(CommandKind.Diagnose);
        _api.Responses.Enqueue(new CheckInResponse { Commands = [diagnose] });
        _api.Responses.Enqueue(new CheckInResponse { Commands = [diagnose] });

        await _agent.RunOnceAsync(CancellationToken.None);
        await _agent.RunOnceAsync(CancellationToken.None);
        await _agent.RunOnceAsync(CancellationToken.None);

        var result = Assert.Single(_api.Reports[^2].CommandResults);
        Assert.True(result.Succeeded);
        Assert.NotEmpty(_api.Reports[^2].Diagnostics);
        Assert.Empty(_api.Reports[^1].CommandResults);
        Assert.Single(JsonSerializer.Deserialize<List<ExecutedCommand>>(File.ReadAllText(AgentFiles.ExecutedPath), ConfigSerializer.Options)!);
    }

    [Fact]
    public async Task Reapply_and_reset_commands_use_the_engine()
    {
        await EnrollAsync();
        _api.Responses.Enqueue(new CheckInResponse { Policy = Policy(1) });
        await _agent.RunOnceAsync(CancellationToken.None);
        await _loop.TickAsync(CancellationToken.None);
        Assert.Single(_f.Platform.RouteTable);

        _api.Responses.Enqueue(new CheckInResponse { Commands = [Command(CommandKind.ResetToDefaults)] });
        await _agent.RunOnceAsync(CancellationToken.None);
        Assert.Empty(_f.Platform.RouteTable);
        _api.Responses.Enqueue(new CheckInResponse { Commands = [Command(CommandKind.Reapply)] });
        await _agent.RunOnceAsync(CancellationToken.None);
        await _agent.RunOnceAsync(CancellationToken.None);

        Assert.Single(_f.Platform.RouteTable);
        Assert.All(_api.Reports.SelectMany(r => r.CommandResults), r => Assert.True(r.Succeeded, r.Detail));
        Assert.Equal(2, _api.Reports.SelectMany(r => r.CommandResults).Count());
    }

    [Fact]
    public async Task Unsigned_foreign_expired_or_too_long_commands_are_refused_without_running()
    {
        using var stranger = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        await EnrollAsync();
        var unsigned = Command(CommandKind.ResetToDefaults, key: stranger);
        var otherPc = Command(CommandKind.ResetToDefaults, device: Guid.NewGuid().ToString("D"));
        var longCommand = SigningRequests.CreateCommand(CommandKind.ResetToDefaults, "team-a", [_api.DeviceId.ToString("D")], _f.Time.GetUtcNow(), TimeSpan.FromHours(1));
        var tooLong = EnvelopeSigner.Sign(longCommand with { ExpiresAt = longCommand.IssuedAt.AddHours(25) }, _adminKey);
        var expired = Command(CommandKind.ResetToDefaults);
        _api.Responses.Enqueue(new CheckInResponse { Policy = Policy(1) });
        await _agent.RunOnceAsync(CancellationToken.None);
        await _loop.TickAsync(CancellationToken.None);
        _f.Time.Advance(TimeSpan.FromMinutes(11));
        _api.Responses.Enqueue(new CheckInResponse { Commands = [unsigned, otherPc, tooLong, expired] });

        await _agent.RunOnceAsync(CancellationToken.None);
        await _agent.RunOnceAsync(CancellationToken.None);

        Assert.Single(_f.Platform.RouteTable);
        var results = _api.Reports[^1].CommandResults;
        Assert.Equal(4, results.Count);
        Assert.All(results, r => Assert.False(r.Succeeded));
        Assert.Contains(results, r => r.Detail!.Contains(nameof(VerifyFailure.UnknownKey), StringComparison.Ordinal));
        Assert.Contains(results, r => r.Detail!.Contains(nameof(VerifyFailure.NotTargeted), StringComparison.Ordinal));
        Assert.Contains(results, r => r.Detail!.Contains(nameof(VerifyFailure.LifetimeTooLong), StringComparison.Ordinal));
        Assert.Contains(results, r => r.Detail!.Contains(nameof(VerifyFailure.Expired), StringComparison.Ordinal));
        Assert.False(File.Exists(AgentFiles.ExecutedPath));
    }

    [Fact]
    public async Task When_the_server_is_unreachable_the_last_policy_stays_and_results_are_sent_later()
    {
        await EnrollAsync();
        _api.Responses.Enqueue(new CheckInResponse { Policy = Policy(1), Commands = [Command(CommandKind.Diagnose)] });
        await _agent.RunOnceAsync(CancellationToken.None);
        await _loop.TickAsync(CancellationToken.None);
        _api.Failure = new HttpRequestException("연결 거부");

        _f.Time.Advance(TimeSpan.FromMinutes(1));
        await _agent.TickAsync(CancellationToken.None);
        _f.Time.Advance(TimeSpan.FromMinutes(1));
        await _agent.TickAsync(CancellationToken.None);
        _f.Time.Advance(TimeSpan.FromMinutes(20));
        await _loop.TickAsync(CancellationToken.None);
        var during = _api.Reports.Count;
        _api.Failure = null;
        _f.Time.Advance(TimeSpan.FromMinutes(1));
        await _agent.TickAsync(CancellationToken.None);

        Assert.Single(_f.Platform.RouteTable);
        Assert.Equal(1, _loop.Policy!.Version);
        Assert.Single(_log, l => l.Contains("서버에 닿지 못해", StringComparison.Ordinal));
        Assert.Equal(during + 1, _api.Reports.Count);
        Assert.Single(_api.Reports[^1].CommandResults);
        Assert.Empty(AgentFiles.LoadState().PendingResults);
    }

    [Fact]
    public async Task Revoked_certificate_is_logged_and_the_pc_keeps_its_policy()
    {
        await EnrollAsync();
        _api.Failure = new AgentApiException(HttpStatusCode.Unauthorized, "거부");

        _f.Time.Advance(TimeSpan.FromMinutes(1));
        await _agent.TickAsync(CancellationToken.None);

        Assert.Contains(_log, l => l.Contains("장치 인증서를 받지 않습니다", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Certificate_is_renewed_from_thirty_days_before_expiry_and_the_old_one_removed_after_use()
    {
        _api.Lifetime = TimeSpan.FromDays(40);
        await EnrollAsync();
        var first = AgentFiles.LoadState();
        _f.Time.Advance(TimeSpan.FromDays(9));
        await _agent.RunOnceAsync(CancellationToken.None);
        Assert.Empty(_api.Renewals);

        _f.Time.Advance(TimeSpan.FromDays(2));
        _api.Lifetime = TimeSpan.FromDays(365);
        await _agent.RunOnceAsync(CancellationToken.None);

        var renewed = AgentFiles.LoadState();
        Assert.Single(_api.Renewals);
        Assert.NotEqual(first.CertificateThumbprint, renewed.CertificateThumbprint);
        Assert.Equal(renewed.CertificateThumbprint, _api.CheckInThumbprints[^1]);
        Assert.Null(_identity.Find(first.CertificateThumbprint!));
        Assert.False(_identity.Keys.ContainsKey(first.KeyName!));
        Assert.Null(renewed.PreviousKeyName);
        Assert.Single(_identity.Keys);
    }

    [Fact]
    public async Task Failed_renewal_still_checks_in_with_the_current_certificate_and_reuses_the_new_key_next_time()
    {
        _api.Lifetime = TimeSpan.FromDays(20);
        await EnrollAsync();
        var first = AgentFiles.LoadState();
        _api.RenewFailure = new HttpRequestException("끊김");

        await _agent.RunOnceAsync(CancellationToken.None);
        var pending = AgentFiles.LoadState().RenewalKeyName;
        _api.RenewFailure = null;
        await _agent.RunOnceAsync(CancellationToken.None);

        Assert.Equal(first.CertificateThumbprint, _api.CheckInThumbprints[^2]);
        Assert.NotNull(pending);
        Assert.Equal(pending, AgentFiles.LoadState().KeyName);
        Assert.Single(_identity.Keys);
    }

    [Fact]
    public void Server_trust_accepts_only_the_pinned_key_or_the_company_ca()
    {
        using var serverKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var server = new System.Security.Cryptography.X509Certificates.CertificateRequest("CN=netsteer.corp", serverKey, HashAlgorithmName.SHA256)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        var pin = Convert.ToHexString(SHA256.HashData(server.PublicKey.ExportSubjectPublicKeyInfo()));
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var root = new System.Security.Cryptography.X509Certificates.CertificateRequest("CN=Other CA", other, HashAlgorithmName.SHA256)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));

        Assert.True(ServerTrust.Pinned(pin).Accepts(server, System.Net.Security.SslPolicyErrors.RemoteCertificateChainErrors));
        Assert.True(ServerTrust.Pinned(string.Join(':', pin.Chunk(2).Select(c => new string(c)))).Accepts(server, System.Net.Security.SslPolicyErrors.None));
        Assert.False(ServerTrust.Pinned(new string('0', 64)).Accepts(server, System.Net.Security.SslPolicyErrors.None));
        Assert.False(ServerTrust.CompanyCa(root).Accepts(server, System.Net.Security.SslPolicyErrors.RemoteCertificateChainErrors));
        Assert.Throws<FormatException>(() => ServerTrust.Pinned("abc"));
        Assert.Null(ServerTrust.From(new ManagementSettings { ServerUrl = "https://x" }, out var problem));
        Assert.NotNull(problem);
    }

    [Fact]
    public void Agent_is_set_up_only_for_a_managed_pc_with_an_https_server_and_a_way_to_check_it()
    {
        var good = new ManagementSettings { Mode = ManagementMode.Managed, Group = "team-a", ServerUrl = "https://netsteer.corp:8443", ServerPin = new string('b', 64) };

        using (var connection = AgentSetup.Connect(good, out var none))
        {
            Assert.NotNull(connection);
            Assert.Null(none);
        }

        Assert.Null(AgentSetup.Connect(good with { Mode = ManagementMode.Standalone }, out var standalone));
        Assert.Null(standalone);
        Assert.Null(AgentSetup.Connect(good with { ServerUrl = "http://netsteer.corp" }, out var http));
        Assert.Contains("https", http, StringComparison.Ordinal);
        Assert.Null(AgentSetup.Connect(good with { ServerPin = null }, out var noTrust));
        Assert.NotNull(noTrust);
        Assert.Null(AgentSetup.Connect(good with { Group = null }, out var noGroup));
        Assert.NotNull(noGroup);
    }
}
