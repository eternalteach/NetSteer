using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using NetSteer.Contracts.Agent;
using NetSteer.Contracts.Signing;
using NetSteer.Server.Admin;
using NetSteer.Server.Data;
using NetSteer.Server.Hosting;
using NetSteer.Server.Tests.Support;

namespace NetSteer.Server.Tests;

/// <summary>1분 체크인: 상태 저장, 정책과 명령 내려주기, 시범 배포, 보존 기간.</summary>
public sealed class CheckInTests : IAsyncLifetime
{
    private readonly ECDsa _adminKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private ServerFixture _server = null!;

    public async Task InitializeAsync()
    {
        _server = await ServerFixture.StartAsync();
        await _server.GroupAsync();
        await _server.KeyAsync(_adminKey);
    }

    public async Task DisposeAsync()
    {
        await _server.DisposeAsync();
        _adminKey.Dispose();
    }

    [Fact]
    public async Task Same_report_twice_adds_one_record_but_updates_last_seen()
    {
        using var agent = new FakeAgent();
        await _server.EnrollAsync(agent);

        await _server.CheckInAsync(agent);
        _server.Time.Advance(TimeSpan.FromMinutes(1));
        await _server.AgentAsync<CheckInResponse>("/agent/v1/checkin", agent.Report() with { ReportedAt = _server.Time.Now }, agent.Certificate);
        _server.Time.Advance(TimeSpan.FromMinutes(1));
        await _server.AgentAsync<CheckInResponse>("/agent/v1/checkin", agent.Report() with { Errors = ["경로 추가 실패"] }, agent.Certificate);

        var records = await _server.DbAsync(db => db.StatusRecords.Where(r => r.DeviceId == agent.DeviceId).CountAsync());
        var device = await _server.DbAsync(db => db.Devices.SingleAsync(d => d.Id == agent.DeviceId));
        Assert.Equal(2, records);
        Assert.Equal(_server.Time.Now, device.LastSeenAt);
        Assert.Contains("경로 추가 실패", device.LatestReportJson, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Records_older_than_ninety_days_are_purged_and_audit_is_kept()
    {
        using var agent = new FakeAgent();
        await _server.EnrollAsync(agent);
        await _server.CheckInAsync(agent);
        _server.Time.Advance(TimeSpan.FromDays(91));
        await _server.AgentAsync<CheckInResponse>("/agent/v1/checkin", agent.Report() with { Errors = ["새 오류"] }, agent.Certificate);

        var removed = await _server.WithAsync<ServerDb, int>(db => RetentionJob.PurgeAsync(db, new ServerOptions(), _server.Time.Now));

        Assert.Equal(1, removed);
        Assert.Equal(1, await _server.DbAsync(db => db.StatusRecords.CountAsync()));
        Assert.NotEmpty(await _server.DbAsync(db => db.Audit.ToListAsync()));
    }

    [Fact]
    public async Task Newer_policy_is_sent_once_the_pc_reports_an_older_version()
    {
        using var agent = new FakeAgent();
        await _server.EnrollAsync(agent);
        var release = await _server.DeployAsync(_adminKey);

        var first = await _server.CheckInAsync(agent, policyVersion: 0);
        var applied = await _server.CheckInAsync(agent, policyVersion: release.Version);

        Assert.NotNull(first.Policy);
        Assert.Equal(release.EnvelopeJson, first.Policy!.ToJson());
        Assert.True(SignatureVerifier.VerifyPolicy(first.Policy, new TrustedKeys([TrustedKey.FromPublicKey(_adminKey)], []), "team-a", 0).Ok);
        Assert.Null(applied.Policy);
    }

    [Fact]
    public async Task Pilot_pcs_get_the_new_policy_first_and_the_rest_after_promotion()
    {
        using var pilot = new FakeAgent("PILOT");
        using var regular = new FakeAgent("REGULAR");
        await _server.EnrollAsync(pilot, pilot: true);
        await _server.EnrollAsync(regular);
        _server.Time.Advance(TimeSpan.FromMinutes(1));

        var release = await _server.DeployAsync(_adminKey);
        var pilotGets = await _server.CheckInAsync(pilot);
        var regularBefore = await _server.CheckInAsync(regular);
        await _server.WithAsync<PolicyReleaseService>(p => p.PromoteAsync("team-a", release.Version, Flows.Admin));
        var regularAfter = await _server.CheckInAsync(regular);

        Assert.Equal(ReleaseStage.Pilot, release.Stage);
        Assert.NotNull(pilotGets.Policy);
        Assert.Null(regularBefore.Policy);
        Assert.NotNull(regularAfter.Policy);
    }

    [Fact]
    public async Task Pc_still_on_an_older_version_gets_the_last_full_release_while_a_newer_one_is_in_pilot()
    {
        using var pilot = new FakeAgent("PILOT");
        using var regular = new FakeAgent("REGULAR");
        await _server.EnrollAsync(regular);
        var v1 = await _server.DeployAsync(_adminKey);
        await _server.EnrollAsync(pilot, pilot: true);
        var v2 = await _server.DeployAsync(_adminKey, "사내망 2");

        var response = await _server.CheckInAsync(regular, policyVersion: 0);

        Assert.Equal(ReleaseStage.All, v1.Stage);
        Assert.Equal(ReleaseStage.Pilot, v2.Stage);
        Assert.Equal(1, SigningRequests.ReadPolicy(response.Policy!.ToJson()).Version);
    }

    [Fact]
    public async Task Commands_go_only_to_their_targets_until_a_result_comes_back_and_not_after_expiry()
    {
        using var target = new FakeAgent("TARGET");
        using var bystander = new FakeAgent("BYSTANDER");
        await _server.EnrollAsync(target);
        await _server.EnrollAsync(bystander);
        var command = SigningRequests.CreateCommand(CommandKind.Diagnose, "team-a", [target.DeviceId.ToString("D")], _server.Time.Now, TimeSpan.FromMinutes(10));
        await _server.WithAsync<CommandService>(c => c.UploadAsync(EnvelopeSigner.Sign(command, _adminKey).ToJson(), Flows.Admin));

        var first = await _server.CheckInAsync(target);
        var resent = await _server.CheckInAsync(target);
        var other = await _server.CheckInAsync(bystander);
        await _server.CheckInAsync(target, 0, new CommandResult(command.Id, true, "진단 4개 통과"));
        var afterResult = await _server.CheckInAsync(target);

        Assert.Single(first.Commands);
        Assert.Single(resent.Commands);
        Assert.Empty(other.Commands);
        Assert.Empty(afterResult.Commands);
        var row = await _server.DbAsync(db => db.CommandTargets.SingleAsync());
        Assert.True(row.Succeeded);
        Assert.Equal("진단 4개 통과", row.Detail);
        Assert.NotNull(row.DeliveredAt);
    }

    [Fact]
    public async Task Expired_command_is_not_sent()
    {
        using var agent = new FakeAgent();
        await _server.EnrollAsync(agent);
        var command = SigningRequests.CreateCommand(CommandKind.Reapply, "team-a", [agent.DeviceId.ToString("D")], _server.Time.Now, TimeSpan.FromMinutes(10));
        await _server.WithAsync<CommandService>(c => c.UploadAsync(EnvelopeSigner.Sign(command, _adminKey).ToJson(), Flows.Admin));
        _server.Time.Advance(TimeSpan.FromMinutes(10));

        Assert.Empty((await _server.CheckInAsync(agent)).Commands);
    }

    [Fact]
    public async Task Result_for_a_command_the_pc_was_not_given_is_ignored()
    {
        using var agent = new FakeAgent();
        await _server.EnrollAsync(agent);

        await _server.CheckInAsync(agent, 0, new CommandResult(Guid.NewGuid(), true, null));

        Assert.Equal(0, await _server.DbAsync(db => db.CommandTargets.CountAsync()));
    }
}
