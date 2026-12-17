using System.Text;
using Microsoft.EntityFrameworkCore;
using NetSteer.Contracts.Signing;
using NetSteer.Core;
using NetSteer.Core.Configuration;
using NetSteer.Server.Data;

namespace NetSteer.Server.Admin;

/// <summary>
/// 정책 배포(설계 "정책 서명"). 서버는 서명하지 않는다: [배포 준비]로 서명할 내용을 만들고, 관리자 PC에서 서명해 올린
/// 봉투가 그 내용과 같고 등록된 키로 서명됐을 때만 배포한다. 시범 PC에 먼저 주고 [전체 배포]로 나머지에 준다(결정 2026-12-17).
/// </summary>
public sealed class PolicyReleaseService(ServerDb db, SigningKeyService keys, AuditLog audit, TimeProvider time)
{
    public async Task<PolicyDocument?> LatestReleasedAsync(string groupId, CancellationToken cancellationToken = default)
    {
        var release = await db.PolicyReleases.AsNoTracking()
            .Where(r => r.GroupId == groupId)
            .OrderByDescending(r => r.Version)
            .FirstOrDefaultAsync(cancellationToken).ConfigureAwait(false);
        return release is null ? null : SigningRequests.ReadPayload<PolicyDocument>(SignedEnvelope.FromJson(release.EnvelopeJson), PolicyDocument.TypeName);
    }

    /// <summary>[배포 준비]: 버전은 마지막 배포 + 1, 폐기된 서명 키 목록을 넣는다.</summary>
    public async Task<PolicyDraft> PrepareAsync(string groupId, NetSteerConfig settings, PolicyLocks locks, ProtectedAdditions protectedAdditions, string user, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(settings);
        _ = await db.Groups.FindAsync([groupId], cancellationToken).ConfigureAwait(false)
            ?? throw new RejectedException($"그룹 {groupId}이 없습니다.");
        var errors = ConfigValidator.Validate(settings).Where(i => i.Severity == IssueSeverity.Error).Select(i => $"{i.Subject}: {i.Message}").ToList();
        if (errors.Count > 0)
        {
            throw new RejectedException("설정에 오류가 있어 배포 준비를 하지 않았습니다.", errors);
        }

        var lastVersion = await LastVersionAsync(groupId, cancellationToken).ConfigureAwait(false);
        var revoked = await db.SigningKeys.Where(k => k.RevokedAt != null).Select(k => k.KeyId).OrderBy(k => k).ToListAsync(cancellationToken).ConfigureAwait(false);
        var document = new PolicyDocument
        {
            Group = groupId,
            Version = lastVersion + 1,
            Locks = locks ?? new PolicyLocks(),
            Settings = settings,
            Protected = protectedAdditions ?? new ProtectedAdditions(),
            RevokedKeyIds = revoked,
        };
        var payload = Encoding.UTF8.GetString(EnvelopeSigner.PayloadOf(document));
        var draft = await db.PolicyDrafts.FindAsync([groupId], cancellationToken).ConfigureAwait(false);
        if (draft is null)
        {
            draft = new PolicyDraft { GroupId = groupId, PayloadJson = payload, PreparedBy = user };
            db.PolicyDrafts.Add(draft);
        }

        draft.Version = document.Version;
        draft.PayloadJson = payload;
        draft.PreparedBy = user;
        draft.PreparedAt = time.GetUtcNow();
        audit.Record(user, AuditActions.PolicyPrepared, groupId, $"버전 {document.Version}");
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        return draft;
    }

    /// <summary>마지막 배포본을 그대로 두고 폐기 키 목록만 갱신한 "키 교체" 정책을 준비한다.</summary>
    public async Task<PolicyDraft> PrepareKeyRotationAsync(string groupId, string user, CancellationToken cancellationToken = default)
    {
        var last = await LatestReleasedAsync(groupId, cancellationToken).ConfigureAwait(false)
            ?? throw new RejectedException($"그룹 {groupId}에는 아직 배포한 정책이 없습니다.");
        return await PrepareAsync(groupId, last.Settings, last.Locks, last.Protected, user, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>서명본을 올린다. 확인을 통과하면 시범 PC가 있으면 시범 배포, 없으면 바로 전체 배포.</summary>
    public async Task<PolicyRelease> UploadAsync(string groupId, string envelopeJson, string user, CancellationToken cancellationToken = default)
    {
        var draft = await db.PolicyDrafts.FindAsync([groupId], cancellationToken).ConfigureAwait(false)
            ?? throw new RejectedException("이 그룹에는 준비한 정책이 없습니다. [배포 준비]를 먼저 하세요.");
        var envelope = ParseEnvelope(envelopeJson);
        var lastVersion = await LastVersionAsync(groupId, cancellationToken).ConfigureAwait(false);
        var result = SignatureVerifier.VerifyPolicy(envelope, await keys.TrustedAsync(cancellationToken).ConfigureAwait(false), groupId, lastVersion);
        if (!result.Ok)
        {
            await RejectAsync(user, groupId, Explain(result.Failure), cancellationToken).ConfigureAwait(false);
        }

        if (!EnvelopeSigner.PayloadOf(result.Value!).AsSpan().SequenceEqual(Encoding.UTF8.GetBytes(draft.PayloadJson)))
        {
            await RejectAsync(user, groupId, "서명본의 내용이 [배포 준비]로 만든 내용과 다릅니다. 준비한 파일 그대로 서명하세요.", cancellationToken).ConfigureAwait(false);
        }

        var anyPilot = await db.Devices.AnyAsync(d => d.GroupId == groupId && d.Pilot && d.State == Contracts.Agent.EnrollState.Approved, cancellationToken).ConfigureAwait(false);
        var release = new PolicyRelease
        {
            GroupId = groupId,
            Version = result.Value!.Version,
            EnvelopeJson = envelope.ToJson(),
            KeyId = envelope.KeyId,
            Stage = anyPilot ? ReleaseStage.Pilot : ReleaseStage.All,
            DeployedBy = user,
            DeployedAt = time.GetUtcNow(),
        };
        db.PolicyReleases.Add(release);
        db.PolicyDrafts.Remove(draft);
        audit.Record(user, AuditActions.PolicyDeployed, groupId, $"버전 {release.Version}, {(anyPilot ? "시범 PC에 먼저" : "전체")}, 키 {envelope.KeyId}");
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        return release;
    }

    /// <summary>[전체 배포]: 시범 배포 중인 버전을 그룹 전체에 준다.</summary>
    public async Task PromoteAsync(string groupId, long version, string user, CancellationToken cancellationToken = default)
    {
        var release = await db.PolicyReleases.SingleOrDefaultAsync(r => r.GroupId == groupId && r.Version == version, cancellationToken).ConfigureAwait(false)
            ?? throw new RejectedException("그런 배포가 없습니다.");
        if (release.Stage == ReleaseStage.All)
        {
            return;
        }

        release.Stage = ReleaseStage.All;
        release.PromotedAt = time.GetUtcNow();
        release.PromotedBy = user;
        audit.Record(user, AuditActions.PolicyPromoted, groupId, $"버전 {version}");
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
    }

    internal static SignedEnvelope ParseEnvelope(string envelopeJson)
    {
        try
        {
            var envelope = SignedEnvelope.FromJson(envelopeJson ?? string.Empty);
            return envelope is { KeyId: not null, Alg: not null, Payload: not null, Signature: not null }
                ? envelope
                : throw new RejectedException("서명본 형식이 아닙니다.");
        }
        catch (System.Text.Json.JsonException ex)
        {
            throw new RejectedException("서명본 형식이 아닙니다.", ex);
        }
    }

    internal static string Explain(VerifyFailure failure) => failure switch
    {
        VerifyFailure.UnknownKey => "등록되지 않은 키로 서명했습니다. [등록] 화면에서 그 관리자 PC의 공개 키를 먼저 등록하세요.",
        VerifyFailure.RevokedKey => "폐기된 키로 서명했습니다.",
        VerifyFailure.BadSignature => "서명이 맞지 않습니다. 서명 뒤에 파일이 바뀌었을 수 있습니다.",
        VerifyFailure.WrongType => "정책 서명본이 아닙니다(명령 서명본일 수 있습니다).",
        VerifyFailure.WrongGroup => "다른 그룹의 정책입니다.",
        VerifyFailure.NotNewer => "이미 배포한 버전보다 높지 않습니다.",
        VerifyFailure.UnsupportedAlg => "지원하지 않는 서명 방식입니다.",
        VerifyFailure.Expired => "명령의 기한이 지났습니다.",
        VerifyFailure.NotYetValid => "명령의 발행 시각이 미래입니다. 관리자 PC의 시계를 확인하세요.",
        VerifyFailure.LifetimeTooLong => "명령의 유효 기간이 24시간을 넘습니다.",
        _ => "서명본을 읽을 수 없습니다.",
    };

    private async Task<long> LastVersionAsync(string groupId, CancellationToken cancellationToken) =>
        await db.PolicyReleases.Where(r => r.GroupId == groupId).Select(r => (long?)r.Version).MaxAsync(cancellationToken).ConfigureAwait(false) ?? 0;

    private async Task RejectAsync(string user, string groupId, string reason, CancellationToken cancellationToken)
    {
        db.ChangeTracker.Clear();
        audit.Record(user, AuditActions.PolicyRejected, groupId, reason);
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        throw new RejectedException(reason);
    }
}
