using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;
using NetSteer.Contracts.Agent;
using NetSteer.Contracts.Signing;
using NetSteer.Server.Admin;
using NetSteer.Server.Data;
using NetSteer.Server.Hosting;

namespace NetSteer.Server.Agent;

/// <summary>1분마다 오는 체크인: 상태 저장(바뀐 것만), 내려줄 정책과 명령 고르기, 명령 결과 기록.</summary>
public sealed class CheckInService(ServerDb db, TimeProvider time, ServerOptions options)
{
    public async Task<CheckInResponse> CheckInAsync(Device device, StatusReport report, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(device);
        ArgumentNullException.ThrowIfNull(report);
        if (!string.Equals(report.DeviceId, device.Id.ToString("D"), StringComparison.OrdinalIgnoreCase))
        {
            throw new RejectedException("보고의 PC id가 인증서와 다릅니다.");
        }

        var now = time.GetUtcNow();
        device.LastSeenAt = now;
        device.PolicyVersion = report.PolicyVersion;
        // 이름이 이상하면 등록 때 이름을 그대로 두고 보고는 받는다.
        if (EnrollmentService.TryCleanName(report.DeviceName, out var name))
        {
            device.Name = name;
        }

        var json = AgentJson.Serialize(report);
        device.LatestReportJson = json;
        var hash = ContentHash(report);
        var lastHash = await db.StatusRecords
            .Where(r => r.DeviceId == device.Id)
            .OrderByDescending(r => r.Id)
            .Select(r => r.ContentHash)
            .FirstOrDefaultAsync(cancellationToken).ConfigureAwait(false);
        if (!string.Equals(lastHash, hash, StringComparison.Ordinal))
        {
            db.StatusRecords.Add(new DeviceStatusRecord { DeviceId = device.Id, ReceivedAt = now, ReportJson = json, ContentHash = hash });
        }

        await RecordResultsAsync(device, report, now, cancellationToken).ConfigureAwait(false);

        var release = await db.PolicyReleases
            .Where(r => r.GroupId == device.GroupId && r.Version > report.PolicyVersion && (r.Stage == ReleaseStage.All || device.Pilot))
            .OrderByDescending(r => r.Version)
            .FirstOrDefaultAsync(cancellationToken).ConfigureAwait(false);

        var targets = await db.CommandTargets
            .Where(t => t.DeviceId == device.Id && t.ReportedAt == null)
            .Join(db.Commands.Where(c => c.ExpiresAt > now), t => t.CommandId, c => c.Id, (t, c) => new { Target = t, c.EnvelopeJson, c.CreatedAt })
            .OrderBy(x => x.CreatedAt)
            .ToListAsync(cancellationToken).ConfigureAwait(false);
        foreach (var t in targets)
        {
            t.Target.DeliveredAt ??= now;
        }

        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        return new CheckInResponse
        {
            Policy = release is null ? null : SignedEnvelope.FromJson(release.EnvelopeJson),
            Commands = [.. targets.Select(t => SignedEnvelope.FromJson(t.EnvelopeJson))],
            NextCheckInSeconds = options.CheckInSeconds,
        };
    }

    /// <summary>보고 시각을 뺀 내용의 해시.</summary>
    internal static string ContentHash(StatusReport report) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(AgentJson.Serialize(report with { ReportedAt = default, CommandResults = [] }))));

    private async Task RecordResultsAsync(Device device, StatusReport report, DateTimeOffset now, CancellationToken cancellationToken)
    {
        foreach (var result in report.CommandResults)
        {
            var target = await db.CommandTargets.FindAsync([result.CommandId, device.Id], cancellationToken).ConfigureAwait(false);
            if (target is not null && target.ReportedAt is null)
            {
                target.Succeeded = result.Succeeded;
                target.Detail = result.Detail is { Length: > 500 } d ? d[..500] : result.Detail;
                target.ReportedAt = now;
            }
        }
    }
}
