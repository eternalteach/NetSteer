using System.Security.Cryptography;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using NetSteer.Contracts.Signing;
using NetSteer.Core.Configuration;
using NetSteer.Server.Admin;
using NetSteer.Server.Auth;
using NetSteer.Server.Data;
using NetSteer.Server.Tests.Support;

namespace NetSteer.Server.Tests;

/// <summary>보기 전용 계정 거부와 중요한 작업의 TOTP 다시 받기(결정 4).</summary>
public sealed class AdminActionTests : IAsyncLifetime
{
    private readonly ECDsa _signingKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private ServerFixture _server = null!;
    private AdminActor _admin = null!;
    private byte[] _adminKey = null!;

    public async Task InitializeAsync()
    {
        _server = await ServerFixture.StartAsync();
        (_admin, _adminKey) = await _server.UserAsync("park");
        await _server.GroupAsync();
        await _server.KeyAsync(_signingKey);
    }

    public async Task DisposeAsync()
    {
        await _server.DisposeAsync();
        _signingKey.Dispose();
    }

    private Task<T> Act<T>(Func<AdminActions, Task<T>> action) => _server.WithAsync(action);

    private Task Act(Func<AdminActions, Task> action) => _server.WithAsync(action);

    [Fact]
    public async Task A_viewer_cannot_change_anything_even_with_a_valid_code()
    {
        var (viewer, viewerKey) = await _server.UserAsync("lee", Roles.Viewer);
        var attempts = new Func<AdminActions, Task>[]
        {
            a => a.CreateGroupAsync(viewer, "team-x", "팀 X", null),
            a => a.ApproveDeviceAsync(viewer, Guid.NewGuid()),
            a => a.RevokeDeviceAsync(viewer, Guid.NewGuid()),
            a => a.RevokeTokenAsync(viewer, Guid.NewGuid()),
            a => a.PreparePolicyAsync(viewer, Flows.Group, Flows.Settings(), new PolicyLocks(), new ProtectedAdditions()),
            a => a.CreateTokenAsync(viewer, _server.Code(viewerKey), Flows.Group, TimeSpan.FromHours(1), 1),
            a => a.AddKeyAsync(viewer, _server.Code(viewerKey), "키", "AAAA"),
            a => a.CreateUserAsync(viewer, _server.Code(viewerKey), "choi", Accounts.Password, Roles.Admin),
            a => a.PromoteAsync(viewer, _server.Code(viewerKey), Flows.Group, 1),
        };
        foreach (var attempt in attempts)
        {
            var ex = await Assert.ThrowsAsync<RejectedException>(() => Act(attempt));
            Assert.Equal(AdminActions.ViewerRefused, ex.Message);
        }

        Assert.Equal(1, await _server.DbAsync(db => db.Groups.CountAsync()));
        Assert.Equal(0, await _server.DbAsync(db => db.EnrollmentTokens.CountAsync()));
        Assert.Equal(0, await _server.DbAsync(db => db.PolicyDrafts.CountAsync()));
        Assert.Equal(1, await _server.DbAsync(db => db.Users.CountAsync(u => u.UserName == "lee")));
    }

    [Fact]
    public async Task Creating_a_token_needs_a_fresh_code_each_time()
    {
        var missing = await Assert.ThrowsAsync<RejectedException>(() => Act(a => a.CreateTokenAsync(_admin, null, Flows.Group, TimeSpan.FromHours(1), 1)));
        Assert.Equal(StepUpVerifier.Refused, missing.Message);

        var code = _server.Code(_adminKey);
        var (token, _) = await Act(a => a.CreateTokenAsync(_admin, code, Flows.Group, TimeSpan.FromHours(1), 1));
        Assert.StartsWith("nst_", token, StringComparison.Ordinal);

        // 같은 30초 구간의 코드는 다음 작업에 다시 쓸 수 없다(유예 시간 없음).
        await Assert.ThrowsAsync<RejectedException>(() => Act(a => a.CreateTokenAsync(_admin, code, Flows.Group, TimeSpan.FromHours(1), 1)));
        await Act(a => a.CreateTokenAsync(_admin, _server.NextCode(_adminKey), Flows.Group, TimeSpan.FromHours(1), 1));

        Assert.Equal(2, await _server.DbAsync(db => db.EnrollmentTokens.CountAsync()));
        var failed = await _server.AuditAsync(AuditActions.StepUpFailed);
        Assert.Equal(2, failed.Count);
        Assert.All(failed, f => Assert.Equal(AuditActions.TokenCreated, f.Target));
    }

    [Fact]
    public async Task The_code_used_to_sign_in_cannot_be_reused_for_a_deploy()
    {
        var code = _server.Code(_adminKey);
        Assert.Equal(LoginOutcome.Succeeded, (await _server.WithAsync<LoginService, LoginResult>(l => l.SignInAsync("park", Accounts.Password, code))).Outcome);

        var draft = await Act(a => a.PreparePolicyAsync(_admin, Flows.Group, Flows.Settings(), new PolicyLocks(), new ProtectedAdditions()));
        var envelope = EnvelopeSigner.Sign(SigningRequests.ReadPolicy(draft.PayloadJson), _signingKey).ToJson();
        await Assert.ThrowsAsync<RejectedException>(() => Act(a => a.UploadPolicyAsync(_admin, code, Flows.Group, envelope)));
        Assert.Equal(0, await _server.DbAsync(db => db.PolicyReleases.CountAsync()));

        var release = await Act(a => a.UploadPolicyAsync(_admin, _server.NextCode(_adminKey), Flows.Group, envelope));
        await Assert.ThrowsAsync<RejectedException>(() => Act(a => a.PromoteAsync(_admin, null, Flows.Group, release.Version)));
        await Act(a => a.PromoteAsync(_admin, _server.NextCode(_adminKey), Flows.Group, release.Version));
    }

    [Fact]
    public async Task A_command_for_one_pc_needs_no_code_but_one_for_several_does()
    {
        using var first = new FakeAgent("A");
        using var second = new FakeAgent("B");
        await _server.EnrollAsync(first);
        await _server.EnrollAsync(second);
        string Sign(params FakeAgent[] agents) => EnvelopeSigner.Sign(
            SigningRequests.CreateCommand(CommandKind.Diagnose, Flows.Group, [.. agents.Select(a => a.DeviceId.ToString("D"))], _server.Time.Now, TimeSpan.FromMinutes(10)),
            _signingKey).ToJson();

        await Act(a => a.UploadCommandAsync(_admin, null, Sign(first)));

        var several = Sign(first, second);
        await Assert.ThrowsAsync<RejectedException>(() => Act(a => a.UploadCommandAsync(_admin, null, several)));
        Assert.Equal(1, await _server.DbAsync(db => db.Commands.CountAsync()));
        await Act(a => a.UploadCommandAsync(_admin, _server.Code(_adminKey), several));
        Assert.Equal(2, await _server.DbAsync(db => db.Commands.CountAsync()));
    }

    [Fact]
    public async Task Signing_key_changes_need_a_code()
    {
        using var second = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var publicKey = TrustedKey.FromPublicKey(second).PublicKeySpki;
        await Assert.ThrowsAsync<RejectedException>(() => Act(a => a.AddKeyAsync(_admin, null, "관리자 PC 2", publicKey)));
        var added = await Act(a => a.AddKeyAsync(_admin, _server.Code(_adminKey), "관리자 PC 2", publicKey));
        await Assert.ThrowsAsync<RejectedException>(() => Act(a => a.RevokeKeyAsync(_admin, null, added.KeyId)));
        await Act(a => a.RevokeKeyAsync(_admin, _server.NextCode(_adminKey), added.KeyId));
        Assert.Single(await _server.AuditAsync(AuditActions.KeyRevoked));
    }

    [Fact]
    public async Task Five_wrong_codes_lock_the_account()
    {
        for (var i = 0; i < LoginService.MaxFailures - 1; i++)
        {
            Assert.Equal(StepUpVerifier.Refused, (await Assert.ThrowsAsync<RejectedException>(() => Act(a => a.CreateTokenAsync(_admin, "000000", Flows.Group, TimeSpan.FromHours(1), 1)))).Message);
        }

        var locked = await Assert.ThrowsAsync<RejectedException>(() => Act(a => a.CreateTokenAsync(_admin, Accounts.WrongCode(_server.Code(_adminKey)), Flows.Group, TimeSpan.FromHours(1), 1)));
        Assert.Equal(LoginResult.LockedMessage, locked.Message);
        Assert.Equal(LoginResult.LockedMessage, (await Assert.ThrowsAsync<RejectedException>(() => Act(a => a.CreateTokenAsync(_admin, _server.Code(_adminKey), Flows.Group, TimeSpan.FromHours(1), 1)))).Message);
        Assert.Equal(LoginOutcome.LockedOut, (await _server.WithAsync<LoginService, LoginResult>(l => l.SignInAsync("park", Accounts.Password, _server.NextCode(_adminKey)))).Outcome);
    }

    [Fact]
    public async Task User_management_needs_a_code_and_keeps_one_admin()
    {
        await Assert.ThrowsAsync<RejectedException>(() => Act(a => a.CreateUserAsync(_admin, null, "choi", Accounts.Password, Roles.Admin)));
        var choi = await Act(a => a.CreateUserAsync(_admin, _server.Code(_adminKey), "choi", Accounts.Password, Roles.Viewer));

        // 쓸 수 있는 관리자가 하나뿐이면 비활성화할 수 없다.
        var last = await Assert.ThrowsAsync<RejectedException>(() => Act(a => a.SetUserDisabledAsync(_admin, _server.NextCode(_adminKey), _admin.UserId, true)));
        Assert.Contains("관리자가 이 계정 하나뿐", last.Message, StringComparison.Ordinal);

        var stampBefore = choi.SecurityStamp;
        await Act(a => a.SetUserDisabledAsync(_admin, _server.NextCode(_adminKey), choi.Id, true));
        var disabled = await _server.DbAsync(db => db.Users.SingleAsync(u => u.Id == choi.Id));
        Assert.True(disabled.Disabled);
        Assert.NotEqual(stampBefore, disabled.SecurityStamp);

        await Act(a => a.SetUserDisabledAsync(_admin, _server.NextCode(_adminKey), choi.Id, false));
        Assert.False((await _server.DbAsync(db => db.Users.SingleAsync(u => u.Id == choi.Id))).Disabled);

        var changes = await _server.AuditAsync(AuditActions.UserChanged);
        Assert.Equal(["비활성화", "다시 활성화"], changes.Select(c => c.Detail));
        var created = Assert.Single(await _server.AuditAsync(AuditActions.UserCreated), c => c.Target == "choi");
        Assert.Equal("park", created.User);
        Assert.Equal("보기 전용", created.Detail);
    }

    [Fact]
    public async Task Another_admin_can_unlock_a_locked_account()
    {
        var (lee, leeKey) = await _server.UserAsync("lee");
        for (var i = 0; i < LoginService.MaxFailures; i++)
        {
            await _server.WithAsync<LoginService, LoginResult>(l => l.SignInAsync("lee", "wrong password!!", null));
        }

        Assert.Contains(await _server.WithAsync<UserAdminService, IReadOnlyList<UserRow>>(u => u.ListAsync()), r => r.UserName == "lee" && r.LockedOut);
        await Act(a => a.UnlockUserAsync(_admin, _server.Code(_adminKey), lee.UserId));
        Assert.Equal(LoginOutcome.Succeeded, (await _server.WithAsync<LoginService, LoginResult>(l => l.SignInAsync("lee", Accounts.Password, _server.Code(leeKey)))).Outcome);
        Assert.Contains(await _server.AuditAsync(AuditActions.UserChanged), c => c.Detail == "잠금 해제" && c.Target == "lee");
    }

    [Fact]
    public async Task The_user_list_shows_roles_and_state()
    {
        await _server.UserAsync("lee", Roles.Viewer);
        await _server.WithAsync<UserAdminService>(u => u.CreateAsync("choi", Accounts.Password, Roles.Admin, "park"));
        var rows = await _server.WithAsync<UserAdminService, IReadOnlyList<UserRow>>(u => u.ListAsync());
        Assert.Equal(["choi", "lee", "park"], rows.Select(r => r.UserName));
        Assert.Equal([Roles.Admin, Roles.Viewer, Roles.Admin], rows.Select(r => r.Role));
        Assert.Equal([false, true, true], rows.Select(r => r.TwoFactorEnabled));
        await Assert.ThrowsAsync<RejectedException>(() => _server.WithAsync<UserAdminService>(u => u.CreateAsync("lee", Accounts.Password, Roles.Viewer, "park")));
        await Assert.ThrowsAsync<RejectedException>(() => _server.WithAsync<UserAdminService>(u => u.CreateAsync("kang", Accounts.Password, "owner", "park")));
    }

    [Fact]
    public async Task Audit_can_be_filtered_by_period_user_and_kind()
    {
        var start = _server.Time.Now;
        await _server.WithAsync<LoginService, LoginResult>(l => l.SignInAsync("park", "wrong password!!", null));
        _server.Time.Advance(TimeSpan.FromHours(1));
        await Act(a => a.CreateGroupAsync(_admin, "team-x", "팀 X", null));

        var logins = await _server.WithAsync<AuditQuery, IReadOnlyList<AuditEntry>>(q => q.SearchAsync(new AuditFilter(Kind: "login")));
        Assert.Equal([AuditActions.LoginFailed], logins.Select(l => l.Action));
        var recent = await _server.WithAsync<AuditQuery, IReadOnlyList<AuditEntry>>(q => q.SearchAsync(new AuditFilter(From: start.AddMinutes(30), User: "park")));
        Assert.Equal([AuditActions.GroupCreated], recent.Select(l => l.Action));
        var all = await _server.WithAsync<AuditQuery, IReadOnlyList<AuditEntry>>(q => q.SearchAsync(new AuditFilter()));
        Assert.True(all[0].Id > all[^1].Id);
        Assert.Contains("park", await _server.WithAsync<AuditQuery, IReadOnlyList<string>>(q => q.UsersAsync()));
    }
}
