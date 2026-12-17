using Microsoft.EntityFrameworkCore;
using NetSteer.Contracts.Agent;
using NetSteer.Contracts.Signing;
using NetSteer.Server.Data;

namespace NetSteer.Server.Admin;

/// <summary>
/// 원격 명령(다시 적용, 환경 진단, 기본값 복원). 관리자 PC에서 서명해 올린 명령만 받고, PC가 다시 서명·대상·기한·재사용을 확인한다.
/// </summary>
public sealed class CommandService(ServerDb db, SigningKeyService keys, AuditLog audit, TimeProvider time)
{
    /// <summary>서명본을 확인 없이 읽어 대상 수를 본다(여러 PC 명령이면 2단계 인증을 다시 받기 위해).</summary>
    public static RemoteCommand Peek(string envelopeJson)
    {
        try
        {
            return SigningRequests.ReadPayload<RemoteCommand>(PolicyReleaseService.ParseEnvelope(envelopeJson), RemoteCommand.TypeName);
        }
        catch (Exception ex) when (ex is System.Text.Json.JsonException or FormatException)
        {
            throw new RejectedException("명령 서명본이 아닙니다.", ex);
        }
    }

    public async Task<PendingCommand> UploadAsync(string envelopeJson, string user, CancellationToken cancellationToken = default)
    {
        var envelope = PolicyReleaseService.ParseEnvelope(envelopeJson);
        var now = time.GetUtcNow();
        var result = SignatureVerifier.VerifyIssuedCommand(envelope, await keys.TrustedAsync(cancellationToken).ConfigureAwait(false), now);
        if (!result.Ok)
        {
            await RejectAsync(user, PolicyReleaseService.Explain(result.Failure), cancellationToken).ConfigureAwait(false);
        }

        var command = result.Value!;
        if (await db.Commands.AnyAsync(c => c.Id == command.Id, cancellationToken).ConfigureAwait(false))
        {
            await RejectAsync(user, "이미 올린 명령입니다.", cancellationToken).ConfigureAwait(false);
        }

        var ids = new List<Guid>();
        foreach (var raw in command.DeviceIds)
        {
            if (!Guid.TryParseExact(raw, "D", out var id))
            {
                await RejectAsync(user, $"PC id {raw}가 형식에 맞지 않습니다.", cancellationToken).ConfigureAwait(false);
            }

            ids.Add(id);
        }

        var known = await db.Devices.Where(d => ids.Contains(d.Id) && d.GroupId == command.Group && d.State == EnrollState.Approved)
            .Select(d => d.Id).ToListAsync(cancellationToken).ConfigureAwait(false);
        var unknown = ids.Except(known).ToList();
        if (unknown.Count > 0)
        {
            await RejectAsync(user, $"그룹 {command.Group}의 승인된 PC가 아닌 대상이 있습니다: {string.Join(", ", unknown)}", cancellationToken).ConfigureAwait(false);
        }

        var pending = new PendingCommand
        {
            Id = command.Id,
            GroupId = command.Group,
            Kind = command.Kind,
            EnvelopeJson = envelope.ToJson(),
            ExpiresAt = command.ExpiresAt,
            CreatedBy = user,
            CreatedAt = now,
            Targets = [.. ids.Select(id => new CommandTarget { CommandId = command.Id, DeviceId = id })],
        };
        db.Commands.Add(pending);
        audit.Record(user, AuditActions.CommandQueued, command.Group, $"{command.Kind}, PC {ids.Count}대, {command.ExpiresAt:u}까지, 명령 {command.Id:D}");
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        return pending;
    }

    private async Task RejectAsync(string user, string reason, CancellationToken cancellationToken)
    {
        db.ChangeTracker.Clear();
        audit.Record(user, AuditActions.CommandRejected, "-", reason);
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        throw new RejectedException(reason);
    }
}
