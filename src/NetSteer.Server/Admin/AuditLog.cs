using NetSteer.Server.Data;

namespace NetSteer.Server.Admin;

/// <summary>
/// 감사 기록. 부른 쪽의 SaveChanges와 같은 저장에 들어가, 기록만 남고 일은 안 되거나 그 반대가 되지 않는다.
/// 토큰 원문, 비밀번호, 코드, 키는 넘기지 않는다.
/// </summary>
public sealed class AuditLog(ServerDb db, TimeProvider time)
{
    public const string AgentUser = "(PC)";
    public const string SystemUser = "(서버)";

    public void Record(string user, string action, string target, string? detail = null) =>
        db.Audit.Add(new AuditEntry { At = time.GetUtcNow(), User = user, Action = action, Target = target, Detail = detail });
}

/// <summary>감사 기록의 작업 이름.</summary>
public static class AuditActions
{
    public const string EnrollRequested = "enroll.requested";
    public const string DeviceApproved = "device.approved";
    public const string DeviceRejected = "device.rejected";
    public const string DeviceRevoked = "device.revoked";
    public const string DevicePilot = "device.pilot";
    public const string CertificateRenewed = "device.renewed";
    public const string TokenCreated = "token.created";
    public const string TokenRevoked = "token.revoked";
    public const string GroupCreated = "group.created";
    public const string KeyAdded = "key.added";
    public const string KeyRevoked = "key.revoked";
    public const string PolicyPrepared = "policy.prepared";
    public const string PolicyDeployed = "policy.deployed";
    public const string PolicyPromoted = "policy.promoted";
    public const string PolicyRejected = "policy.rejected";
    public const string CommandQueued = "command.queued";
    public const string CommandRejected = "command.rejected";
    public const string LoginSucceeded = "login.succeeded";
    public const string LoginFailed = "login.failed";
    public const string LoginLockedOut = "login.locked";
    public const string StepUpFailed = "stepup.failed";
    public const string UserCreated = "user.created";
    public const string UserChanged = "user.changed";
    public const string FirstAdminCreated = "setup.first-admin";
    public const string StatusPurged = "status.purged";
}
