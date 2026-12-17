using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Microsoft.EntityFrameworkCore;
using NetSteer.Contracts.Agent;
using NetSteer.Server.Agent;
using NetSteer.Server.Tests.Support;

namespace NetSteer.Server.Tests;

/// <summary>설계 "PC 등록 순서"와 상호 TLS 장치 확인.</summary>
public sealed class EnrollmentTests : IAsyncLifetime
{
    private ServerFixture _server = null!;

    public async Task InitializeAsync()
    {
        _server = await ServerFixture.StartAsync();
        await _server.GroupAsync();
    }

    public async Task DisposeAsync() => await _server.DisposeAsync();

    [Fact]
    public async Task Valid_token_creates_a_pending_pc_and_uses_up_one_use()
    {
        using var agent = new FakeAgent();
        var token = await _server.TokenAsync(uses: 2);

        var response = await _server.AgentAsync<EnrollResponse>("/agent/v1/enroll", agent.Enroll(token));

        Assert.Equal(EnrollState.Pending, response.State);
        var device = await _server.DbAsync(db => db.Devices.SingleAsync(d => d.Id == response.DeviceId));
        Assert.Equal("team-a", device.GroupId);
        Assert.Equal("DEV-PC-01", device.Name);
        Assert.Null(device.CertificatePem);
        Assert.Equal(1, await _server.DbAsync(db => db.EnrollmentTokens.Select(t => t.UsesLeft).SingleAsync()));
    }

    [Fact]
    public async Task Expired_used_up_revoked_and_unknown_tokens_get_the_same_refusal()
    {
        using var agent = new FakeAgent();
        var expiring = await _server.TokenAsync(lifetime: TimeSpan.FromHours(1));
        var once = await _server.TokenAsync(uses: 1);
        var revoked = await _server.TokenAsync();
        var revokedId = await _server.DbAsync(db => db.EnrollmentTokens.OrderBy(t => t.CreatedAt).Skip(2).Select(t => t.Id).FirstAsync());
        await _server.WithAsync<EnrollmentService>(e => e.RevokeTokenAsync(revokedId, Flows.Admin));
        await _server.AgentAsync<EnrollResponse>("/agent/v1/enroll", agent.Enroll(once));
        _server.Time.Advance(TimeSpan.FromHours(1));

        foreach (var token in new[] { expiring, once, revoked, "nst_made-up" })
        {
            using var response = await _server.PostAsync("/agent/v1/enroll", AgentJson.Serialize(agent.Enroll(token)));
            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
            using var error = System.Text.Json.JsonDocument.Parse(await response.Content.ReadAsStringAsync());
            Assert.Equal(EnrollmentService.TokenRefused, error.RootElement.GetProperty("error").GetString());
        }
    }

    [Fact]
    public async Task Csr_signed_by_another_key_or_with_a_wrong_curve_is_refused()
    {
        using var agent = new FakeAgent();
        var token = await _server.TokenAsync();
        var csr = agent.Csr();
        var tampered = csr.Replace(csr.Split('\n')[2], csr.Split('\n')[2][..^4] + "AAAA", StringComparison.Ordinal);
        using var p384 = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var wrongCurve = new CertificateRequest("CN=x", p384, HashAlgorithmName.SHA256).CreateSigningRequestPem();

        foreach (var bad in new[] { tampered, wrongCurve, "not a csr" })
        {
            using var response = await _server.PostAsync("/agent/v1/enroll", AgentJson.Serialize(new EnrollRequest(token, "PC", bad)));
            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        }

        Assert.Equal(0, await _server.DbAsync(db => db.Devices.CountAsync()));
    }

    [Fact]
    public async Task Token_text_is_kept_only_as_a_hash()
    {
        using var agent = new FakeAgent();
        var token = await _server.TokenAsync();
        await _server.AgentAsync<EnrollResponse>("/agent/v1/enroll", agent.Enroll(token));

        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        var bytes = await File.ReadAllBytesAsync(Path.Combine(_server.Directory, "netsteer.db"));
        var wal = Path.Combine(_server.Directory, "netsteer.db-wal");
        var all = File.Exists(wal) ? [.. bytes, .. await File.ReadAllBytesAsync(wal)] : bytes;

        Assert.True(token.Length > 40);
        Assert.Equal(-1, all.AsSpan().IndexOf(Encoding.UTF8.GetBytes(token[4..20])));
        Assert.True(all.AsSpan().IndexOf(Encoding.UTF8.GetBytes(EnrollmentService.HashToken(token))) >= 0);
    }

    [Fact]
    public async Task Status_is_pending_until_approved_and_only_answers_the_key_holder()
    {
        using var agent = new FakeAgent();
        using var stranger = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var enrolled = await _server.AgentAsync<EnrollResponse>("/agent/v1/enroll", agent.Enroll(await _server.TokenAsync()));
        agent.DeviceId = enrolled.DeviceId;

        var pending = await _server.AgentAsync<EnrollStatusResponse>("/agent/v1/enroll/status", agent.Status(_server.Time.Now));
        using var wrongKey = await _server.PostAsync("/agent/v1/enroll/status", AgentJson.Serialize(agent.Status(_server.Time.Now, stranger)));
        using var stale = await _server.PostAsync("/agent/v1/enroll/status", AgentJson.Serialize(agent.Status(_server.Time.Now.AddMinutes(-6))));

        Assert.Equal(EnrollState.Pending, pending.State);
        Assert.Null(pending.Certificate);
        Assert.Equal(HttpStatusCode.NotFound, wrongKey.StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, stale.StatusCode);
    }

    [Fact]
    public async Task Approval_issues_a_one_year_client_certificate_for_that_pc_and_it_can_check_in()
    {
        using var agent = new FakeAgent();
        await _server.EnrollAsync(agent);

        var certificate = agent.Certificate!;
        Assert.Equal(agent.DeviceId.ToString("D"), certificate.GetNameInfo(X509NameType.SimpleName, false));
        Assert.Equal(_server.Time.Now.AddDays(365).UtcDateTime, certificate.NotAfter.ToUniversalTime(), TimeSpan.FromSeconds(1));
        Assert.Contains(certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>().Single().EnhancedKeyUsages.Cast<Oid>(), o => o.Value == "1.3.6.1.5.5.7.3.2");
        var response = await _server.CheckInAsync(agent);
        Assert.Equal(60, response.NextCheckInSeconds);
    }

    [Fact]
    public async Task Rejected_pc_gets_no_certificate()
    {
        using var agent = new FakeAgent();
        var enrolled = await _server.AgentAsync<EnrollResponse>("/agent/v1/enroll", agent.Enroll(await _server.TokenAsync()));
        agent.DeviceId = enrolled.DeviceId;
        await _server.WithAsync<EnrollmentService>(e => e.RejectAsync(agent.DeviceId, Flows.Admin));

        var status = await _server.AgentAsync<EnrollStatusResponse>("/agent/v1/enroll/status", agent.Status(_server.Time.Now));

        Assert.Equal(EnrollState.Rejected, status.State);
        Assert.Null(status.Certificate);
    }

    [Fact]
    public async Task Revoked_pc_foreign_certificate_and_no_certificate_are_refused_at_check_in()
    {
        using var agent = new FakeAgent();
        using var other = new FakeAgent("OTHER");
        await _server.EnrollAsync(agent);
        await _server.EnrollAsync(other);
        using var foreignKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var foreign = new CertificateRequest($"CN={other.DeviceId:D}", foreignKey, HashAlgorithmName.SHA256)
            .CreateSelfSigned(_server.Time.Now.AddDays(-1), _server.Time.Now.AddDays(30));
        await _server.WithAsync<EnrollmentService>(e => e.RevokeDeviceAsync(agent.DeviceId, Flows.Admin));

        using var revoked = await _server.PostAsync("/agent/v1/checkin", AgentJson.Serialize(agent.Report()), agent.Certificate);
        using var forged = await _server.PostAsync("/agent/v1/checkin", AgentJson.Serialize(other.Report()), foreign);
        using var none = await _server.PostAsync("/agent/v1/checkin", AgentJson.Serialize(other.Report()));

        Assert.Equal(HttpStatusCode.Unauthorized, revoked.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, forged.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, none.StatusCode);
        await _server.CheckInAsync(other);
    }

    [Fact]
    public async Task Expired_certificate_is_refused()
    {
        using var agent = new FakeAgent();
        await _server.EnrollAsync(agent);
        _server.Time.Advance(TimeSpan.FromDays(366));

        using var response = await _server.PostAsync("/agent/v1/checkin", AgentJson.Serialize(agent.Report()), agent.Certificate);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task Report_for_another_pc_is_refused()
    {
        using var agent = new FakeAgent();
        await _server.EnrollAsync(agent);

        using var response = await _server.PostAsync("/agent/v1/checkin", AgentJson.Serialize(agent.Report() with { DeviceId = Guid.NewGuid().ToString("D") }), agent.Certificate);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task Renewal_keeps_the_old_certificate_until_the_new_one_is_first_used()
    {
        using var agent = new FakeAgent();
        await _server.EnrollAsync(agent);
        using var oldKeyCert = X509CertificateLoader.LoadPkcs12(agent.Certificate!.Export(X509ContentType.Pkcs12), null);
        _server.Time.Advance(TimeSpan.FromDays(340));

        agent.NewKey();
        var renewed = await _server.AgentAsync<RenewResponse>("/agent/v1/renew", new RenewRequest(agent.Csr()), oldKeyCert);

        // 응답을 못 받았다고 치고 한 번 더 갱신해도 원래 인증서는 계속 통한다.
        agent.NewKey();
        var again = await _server.AgentAsync<RenewResponse>("/agent/v1/renew", new RenewRequest(agent.Csr()), oldKeyCert);
        agent.Install(again.Certificate);
        Assert.NotEqual(renewed.Certificate, again.Certificate);
        using (var stillOld = await _server.PostAsync("/agent/v1/checkin", AgentJson.Serialize(agent.Report()), oldKeyCert))
        {
            Assert.Equal(HttpStatusCode.OK, stillOld.StatusCode);
        }

        await _server.CheckInAsync(agent);
        using var afterSwitch = await _server.PostAsync("/agent/v1/checkin", AgentJson.Serialize(agent.Report()), oldKeyCert);

        Assert.Equal(HttpStatusCode.Unauthorized, afterSwitch.StatusCode);
        Assert.Equal(_server.Time.Now.AddDays(365).UtcDateTime, agent.Certificate!.NotAfter.ToUniversalTime(), TimeSpan.FromSeconds(1));
    }

    [Fact]
    public async Task Enrollment_is_recorded_in_the_audit_log_without_the_token()
    {
        using var agent = new FakeAgent();
        var token = await _server.TokenAsync();
        await _server.EnrollAsync(agent, token);

        var entries = await _server.DbAsync(db => db.Audit.OrderBy(a => a.Id).ToListAsync());

        Assert.Equal(["group.created", "token.created", "enroll.requested", "device.approved"], entries.Select(e => e.Action));
        Assert.DoesNotContain(entries, e => (e.Detail ?? string.Empty).Contains(token[4..20], StringComparison.Ordinal));
    }
}
