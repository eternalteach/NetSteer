using NetSteer.Contracts.Signing;
using NetSteer.Core.Configuration;
using NetSteer.Server.Agent;
using NetSteer.Server.Auth;
using NetSteer.Server.Data;

namespace NetSteer.Server.Admin;

/// <summary>
/// 웹 화면의 바꾸는 작업이 모두 지나는 입구. 보기 전용 계정은 여기서 막고(버튼을 숨기는 것과 별개로 서버에서 거부),
/// 결정 4의 작업(배포, 여러 PC 명령, 토큰 만들기, 사용자 관리, 서명 키 관리)은 TOTP를 다시 받은 뒤에만 한다.
/// </summary>
public sealed class AdminActions(
    StepUpVerifier stepUp,
    GroupService groups,
    EnrollmentService enrollment,
    SigningKeyService keys,
    PolicyReleaseService policies,
    CommandService commands,
    UserAdminService userAdmin)
{
    public const string ViewerRefused = "보기 전용 계정은 바꾸는 작업을 할 수 없습니다.";

    public Task<DeviceGroup> CreateGroupAsync(AdminActor actor, string id, string name, string? description, CancellationToken cancellationToken = default) =>
        groups.CreateAsync(id, name, description, Admin(actor), cancellationToken);

    public Task ApproveDeviceAsync(AdminActor actor, Guid deviceId, CancellationToken cancellationToken = default) =>
        enrollment.ApproveAsync(deviceId, Admin(actor), cancellationToken);

    public Task RejectDeviceAsync(AdminActor actor, Guid deviceId, CancellationToken cancellationToken = default) =>
        enrollment.RejectAsync(deviceId, Admin(actor), cancellationToken);

    public Task RevokeDeviceAsync(AdminActor actor, Guid deviceId, CancellationToken cancellationToken = default) =>
        enrollment.RevokeDeviceAsync(deviceId, Admin(actor), cancellationToken);

    public Task SetPilotAsync(AdminActor actor, Guid deviceId, bool pilot, CancellationToken cancellationToken = default) =>
        enrollment.SetPilotAsync(deviceId, pilot, Admin(actor), cancellationToken);

    public Task RevokeTokenAsync(AdminActor actor, Guid tokenId, CancellationToken cancellationToken = default) =>
        enrollment.RevokeTokenAsync(tokenId, Admin(actor), cancellationToken);

    public Task<PolicyDraft> PreparePolicyAsync(AdminActor actor, string groupId, NetSteerConfig settings, PolicyLocks locks, ProtectedAdditions additions, CancellationToken cancellationToken = default) =>
        policies.PrepareAsync(groupId, settings, locks, additions, Admin(actor), cancellationToken);

    public Task<PolicyDraft> PrepareKeyRotationAsync(AdminActor actor, string groupId, CancellationToken cancellationToken = default) =>
        policies.PrepareKeyRotationAsync(groupId, Admin(actor), cancellationToken);

    /// <summary>토큰 만들기. 원문은 반환값에만 있다(화면에 한 번만 보여준다).</summary>
    public async Task<(string Token, EnrollmentToken Record)> CreateTokenAsync(AdminActor actor, string? code, string groupId, TimeSpan lifetime, int uses, CancellationToken cancellationToken = default)
    {
        var user = await StepUpAsync(actor, code, AuditActions.TokenCreated, cancellationToken).ConfigureAwait(false);
        return await enrollment.CreateTokenAsync(groupId, lifetime, uses, user, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>서명된 정책 올리기 = 시범 PC에 배포.</summary>
    public async Task<PolicyRelease> UploadPolicyAsync(AdminActor actor, string? code, string groupId, string envelopeJson, CancellationToken cancellationToken = default)
    {
        var user = await StepUpAsync(actor, code, AuditActions.PolicyDeployed, cancellationToken).ConfigureAwait(false);
        return await policies.UploadAsync(groupId, envelopeJson, user, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>[전체 배포].</summary>
    public async Task PromoteAsync(AdminActor actor, string? code, string groupId, long version, CancellationToken cancellationToken = default)
    {
        var user = await StepUpAsync(actor, code, AuditActions.PolicyPromoted, cancellationToken).ConfigureAwait(false);
        await policies.PromoteAsync(groupId, version, user, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>서명된 명령 올리기. 대상이 둘 이상이면 TOTP를 다시 받는다.</summary>
    public async Task<PendingCommand> UploadCommandAsync(AdminActor actor, string? code, string envelopeJson, CancellationToken cancellationToken = default)
    {
        var user = Admin(actor);
        if (CommandService.Peek(envelopeJson).DeviceIds.Distinct(StringComparer.OrdinalIgnoreCase).Count() > 1)
        {
            user = await StepUpAsync(actor, code, AuditActions.CommandQueued, cancellationToken).ConfigureAwait(false);
        }

        return await commands.UploadAsync(envelopeJson, user, cancellationToken).ConfigureAwait(false);
    }

    public async Task<AdminSigningKey> AddKeyAsync(AdminActor actor, string? code, string name, string publicKey, CancellationToken cancellationToken = default)
    {
        var user = await StepUpAsync(actor, code, AuditActions.KeyAdded, cancellationToken).ConfigureAwait(false);
        return await keys.AddAsync(name, publicKey, user, cancellationToken).ConfigureAwait(false);
    }

    public async Task RevokeKeyAsync(AdminActor actor, string? code, string keyId, CancellationToken cancellationToken = default)
    {
        var user = await StepUpAsync(actor, code, AuditActions.KeyRevoked, cancellationToken).ConfigureAwait(false);
        await keys.RevokeAsync(keyId, user, cancellationToken).ConfigureAwait(false);
    }

    public async Task<AdminUser> CreateUserAsync(AdminActor actor, string? code, string userName, string password, string role, CancellationToken cancellationToken = default)
    {
        var user = await StepUpAsync(actor, code, AuditActions.UserCreated, cancellationToken).ConfigureAwait(false);
        return await userAdmin.CreateAsync(userName, password, role, user, cancellationToken).ConfigureAwait(false);
    }

    public async Task SetUserDisabledAsync(AdminActor actor, string? code, string userId, bool disabled, CancellationToken cancellationToken = default)
    {
        var user = await StepUpAsync(actor, code, AuditActions.UserChanged, cancellationToken).ConfigureAwait(false);
        await userAdmin.SetDisabledAsync(userId, disabled, user, cancellationToken).ConfigureAwait(false);
    }

    public async Task UnlockUserAsync(AdminActor actor, string? code, string userId, CancellationToken cancellationToken = default)
    {
        var user = await StepUpAsync(actor, code, AuditActions.UserChanged, cancellationToken).ConfigureAwait(false);
        await userAdmin.UnlockAsync(userId, user, cancellationToken).ConfigureAwait(false);
    }

    private static string Admin(AdminActor actor)
    {
        ArgumentNullException.ThrowIfNull(actor);
        return actor.IsAdmin ? actor.UserName : throw new RejectedException(ViewerRefused);
    }

    private async Task<string> StepUpAsync(AdminActor actor, string? code, string action, CancellationToken cancellationToken)
    {
        var user = Admin(actor);
        await stepUp.VerifyAsync(actor.UserId, code, action, cancellationToken).ConfigureAwait(false);
        return user;
    }
}
