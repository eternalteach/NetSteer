using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using NetSteer.Contracts.Agent;
using NetSteer.Contracts.Signing;
using NetSteer.Core.Planning;
using NetSteer.Server.Data;

namespace NetSteer.Server.Admin;

/// <summary>PC 한 대의 목록 줄. 마지막 보고에서 적용 결과와 드라이버 상태를 꺼낸다.</summary>
public sealed record DeviceRow(Device Device, StatusReport? Report, bool ReportUnreadable)
{
    public static readonly TimeSpan OnlineWindow = TimeSpan.FromMinutes(5);

    public int Errors => Report?.Errors.Count ?? 0;

    public int Conflicts => Report?.Rules.Count(r => r.State == RuleState.Conflict) ?? 0;

    public bool HasProblem => ReportUnreadable || Errors > 0 || Conflicts > 0 || Report?.DriverState == DriverState.Failed;

    public bool Online(DateTimeOffset now) => Device.LastSeenAt is { } seen && seen >= now - OnlineWindow;

    public string Result => ReportUnreadable ? "보고를 읽을 수 없음"
        : Report is null ? "보고 없음"
        : Errors > 0 ? $"오류 {Errors}"
        : Conflicts > 0 ? $"충돌 {Conflicts}"
        : "정상";

    public static DeviceRow From(Device device)
    {
        ArgumentNullException.ThrowIfNull(device);
        var report = Parse(device.LatestReportJson, out var unreadable);
        return new DeviceRow(device, report, unreadable);
    }

    /// <summary>저장된 보고 JSON. 서버가 받은 보고는 체크인 때 형식 확인을 거쳤다. 그래도 읽지 못하면 화면에 그렇게 보여준다.</summary>
    public static StatusReport? Parse(string? json, out bool unreadable)
    {
        unreadable = false;
        if (json is null)
        {
            return null;
        }

        try
        {
            return AgentJson.Parse<StatusReport>(json);
        }
        catch (JsonException)
        {
            unreadable = true;
            return null;
        }
    }
}

public sealed record DashboardSummary(int Total, int Online, int WithProblems, int Pending, IReadOnlyList<PolicyRelease> PilotReleases, IReadOnlyList<DeviceRow> Problems);

/// <summary>적용 이력 한 줄(바뀐 보고만 저장된다).</summary>
public sealed record HistoryRow(DateTimeOffset At, StatusReport? Report);

/// <summary>그룹 목록 한 줄: 승인된 PC 수, 시범 PC 수, 마지막 배포, 준비해 둔 정책.</summary>
public sealed record GroupSummary(DeviceGroup Group, int Devices, int Pilots, PolicyRelease? Latest, PolicyDraft? Draft);

public sealed record CommandRow(PendingCommand Command, CommandTarget Target);

/// <summary>화면이 읽기만 하는 질의. 바꾸는 일은 <see cref="AdminActions"/>로만 한다.</summary>
public sealed class AdminQueries(ServerDb db, TimeProvider time)
{
    public async Task<DashboardSummary> DashboardAsync(CancellationToken cancellationToken = default)
    {
        var approved = await DevicesAsync(cancellationToken: cancellationToken).ConfigureAwait(false);
        var now = time.GetUtcNow();
        var pending = await db.Devices.CountAsync(d => d.State == EnrollState.Pending, cancellationToken).ConfigureAwait(false);
        var pilots = await db.PolicyReleases.AsNoTracking().Where(r => r.Stage == ReleaseStage.Pilot)
            .OrderBy(r => r.GroupId).ThenBy(r => r.Version).ToListAsync(cancellationToken).ConfigureAwait(false);
        var problems = approved.Where(d => d.HasProblem).ToList();
        return new DashboardSummary(approved.Count, approved.Count(d => d.Online(now)), problems.Count, pending, pilots, [.. problems.Take(20)]);
    }

    /// <summary>승인된 PC(또는 그 상태의 PC) 목록, 이름순.</summary>
    public async Task<List<DeviceRow>> DevicesAsync(EnrollState state = EnrollState.Approved, CancellationToken cancellationToken = default)
    {
        var devices = await db.Devices.AsNoTracking().Where(d => d.State == state).OrderBy(d => d.Name).ToListAsync(cancellationToken).ConfigureAwait(false);
        return [.. devices.Select(DeviceRow.From)];
    }

    public async Task<DeviceRow?> DeviceAsync(Guid id, CancellationToken cancellationToken = default)
    {
        var device = await db.Devices.AsNoTracking().FirstOrDefaultAsync(d => d.Id == id, cancellationToken).ConfigureAwait(false);
        return device is null ? null : DeviceRow.From(device);
    }

    public async Task<IReadOnlyList<HistoryRow>> HistoryAsync(Guid deviceId, int take = 20, CancellationToken cancellationToken = default)
    {
        var records = await db.StatusRecords.AsNoTracking().Where(r => r.DeviceId == deviceId)
            .OrderByDescending(r => r.Id).Take(take).ToListAsync(cancellationToken).ConfigureAwait(false);
        return [.. records.Select(r => new HistoryRow(r.ReceivedAt, DeviceRow.Parse(r.ReportJson, out _)))];
    }

    public async Task<IReadOnlyList<CommandRow>> CommandsAsync(Guid deviceId, CancellationToken cancellationToken = default)
    {
        var targets = await db.CommandTargets.AsNoTracking().Where(t => t.DeviceId == deviceId).ToListAsync(cancellationToken).ConfigureAwait(false);
        var ids = targets.Select(t => t.CommandId).ToList();
        var commands = await db.Commands.AsNoTracking().Where(c => ids.Contains(c.Id)).ToDictionaryAsync(c => c.Id, cancellationToken).ConfigureAwait(false);
        return [.. targets.Where(t => commands.ContainsKey(t.CommandId)).Select(t => new CommandRow(commands[t.CommandId], t)).OrderByDescending(r => r.Command.CreatedAt)];
    }

    public Task<List<DeviceGroup>> GroupsAsync(CancellationToken cancellationToken = default) =>
        db.Groups.AsNoTracking().OrderBy(g => g.Id).ToListAsync(cancellationToken);

    public async Task<IReadOnlyList<GroupSummary>> GroupSummariesAsync(CancellationToken cancellationToken = default)
    {
        var groups = await GroupsAsync(cancellationToken).ConfigureAwait(false);
        var devices = await db.Devices.AsNoTracking().Where(d => d.State == EnrollState.Approved)
            .GroupBy(d => d.GroupId).Select(g => new { g.Key, Count = g.Count(), Pilots = g.Count(d => d.Pilot) })
            .ToDictionaryAsync(g => g.Key, cancellationToken).ConfigureAwait(false);
        var releases = (await db.PolicyReleases.AsNoTracking().ToListAsync(cancellationToken).ConfigureAwait(false))
            .GroupBy(r => r.GroupId).ToDictionary(g => g.Key, g => g.MaxBy(r => r.Version));
        var drafts = await db.PolicyDrafts.AsNoTracking().ToDictionaryAsync(d => d.GroupId, cancellationToken).ConfigureAwait(false);
        return [.. groups.Select(g => new GroupSummary(
            g,
            devices.TryGetValue(g.Id, out var c) ? c.Count : 0,
            devices.TryGetValue(g.Id, out var p) ? p.Pilots : 0,
            releases.GetValueOrDefault(g.Id),
            drafts.GetValueOrDefault(g.Id)))];
    }

    public Task<DeviceGroup?> GroupAsync(string id, CancellationToken cancellationToken = default) =>
        db.Groups.AsNoTracking().FirstOrDefaultAsync(g => g.Id == id, cancellationToken);

    public Task<List<PolicyRelease>> ReleasesAsync(string groupId, CancellationToken cancellationToken = default) =>
        db.PolicyReleases.AsNoTracking().Where(r => r.GroupId == groupId).OrderByDescending(r => r.Version).ToListAsync(cancellationToken);

    public Task<PolicyDraft?> DraftAsync(string groupId, CancellationToken cancellationToken = default) =>
        db.PolicyDrafts.AsNoTracking().FirstOrDefaultAsync(d => d.GroupId == groupId, cancellationToken);

    /// <summary>준비해 둔 정책 본문.</summary>
    public async Task<PolicyDocument?> DraftDocumentAsync(string groupId, CancellationToken cancellationToken = default)
    {
        var draft = await DraftAsync(groupId, cancellationToken).ConfigureAwait(false);
        return draft is null ? null : SigningRequests.ReadPolicy(draft.PayloadJson);
    }

    public async Task<PolicyDocument?> LatestReleasedAsync(string groupId, CancellationToken cancellationToken = default)
    {
        var release = await db.PolicyReleases.AsNoTracking().Where(r => r.GroupId == groupId).OrderByDescending(r => r.Version)
            .FirstOrDefaultAsync(cancellationToken).ConfigureAwait(false);
        return release is null ? null : SigningRequests.ReadPayload<PolicyDocument>(SignedEnvelope.FromJson(release.EnvelopeJson), PolicyDocument.TypeName);
    }

    public Task<List<EnrollmentToken>> TokensAsync(CancellationToken cancellationToken = default) =>
        db.EnrollmentTokens.AsNoTracking().OrderByDescending(t => t.CreatedAt).ToListAsync(cancellationToken);

    public Task<List<AdminSigningKey>> KeysAsync(CancellationToken cancellationToken = default) =>
        db.SigningKeys.AsNoTracking().OrderBy(k => k.AddedAt).ToListAsync(cancellationToken);
}
