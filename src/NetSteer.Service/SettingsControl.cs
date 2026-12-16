using System.Text.Json;
using NetSteer.Core;
using NetSteer.Core.Configuration;

namespace NetSteer.Service;

/// <summary>
/// 설정 프로그램이 보낸 새 설정. 단독 모드는 Config(PC 설정 전체), 관리 모드는 Local(로컬 층)만 쓴다.
/// 관리 모드에서 Config는 정책이 관리 해제를 허용할 때 단독 모드로 바꾸는 경우만 받는다.
/// </summary>
public sealed record SettingsCandidate(NetSteerConfig? Config, LocalLayer? Local);

public sealed record CandidatePreview(Preview? Preview, IReadOnlyList<Issue> Errors);

public sealed record SettingsApplyResult(CycleResult? Cycle, IReadOnlyList<Issue> Errors);

/// <summary>대표망 임시 전환처럼 설정 파일을 바꾸지 않는 조작의 결과.</summary>
public sealed record ControlResult(CycleResult? Cycle, string? Error);

public sealed record HistoryEntry(string Id, DateTimeOffset At, string User, string Summary);

public sealed record HistoryRecord(string Id, DateTimeOffset At, string User, string Summary, NetSteerConfig? Config, LocalLayer? Local)
{
    public HistoryEntry Entry => new(Id, At, User, Summary);
}

/// <summary>대표망 확인 결과. Failing이면 트레이가 [다음 순위로 전환]을 띄운다. NetSteer는 스스로 바꾸지 않는다.</summary>
public sealed record PrimaryHealthState(string? NetworkId, int ConsecutiveFailures, bool Failing, DateTimeOffset? CheckedAt)
{
    public static PrimaryHealthState Unknown { get; } = new(null, 0, false, null);
}

/// <summary>저장된 설정 파일 그대로(화면이 고칠 원본). Locks는 관리 모드에서 확인된 정책의 잠금.</summary>
public sealed record SavedSettings(NetSteerConfig Config, LocalLayer Local, PolicyLocks? Locks);

/// <summary>현황 화면의 정책 칸.</summary>
public sealed record PolicyState(string Group, long? Version, DateTimeOffset? CheckedAt, string? LastResult);

/// <summary>파이프가 쓰는 서비스 조작. ServiceLoop가 구현한다.</summary>
public interface ISettingsControl
{
    EffectiveSettings Settings { get; }

    SavedSettings Saved { get; }

    PrimaryHealthState Health { get; }

    IReadOnlyList<string> SkippedPrimaries { get; }

    PolicyState? Policy { get; }

    Task<CandidatePreview> PreviewCandidateAsync(SettingsCandidate candidate, CancellationToken cancellationToken);

    Task<SettingsApplyResult> ApplyCandidateAsync(SettingsCandidate candidate, string user, CancellationToken cancellationToken);

    Task<bool> KeepAsync(Guid applyId, CancellationToken cancellationToken);

    Task<bool> RevertAsync(CancellationToken cancellationToken);

    IReadOnlyList<HistoryEntry> History();

    HistoryRecord? ReadHistory(string id);

    Task<ControlResult> SwitchPrimaryAsync(CancellationToken cancellationToken);

    Task<ControlResult> ClearPrimaryOverrideAsync(CancellationToken cancellationToken);
}

/// <summary>저장한 설정 이력. history\ 아래 한 파일씩, 최근 20개만 둔다.</summary>
public sealed class SettingsHistory(string directory, int keep = SettingsHistory.DefaultKeep)
{
    public const int DefaultKeep = 20;

    public void Add(HistoryRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);
        Directory.CreateDirectory(directory);
        AtomicFile.Write(Path.Combine(directory, record.Id + ".json"), JsonSerializer.Serialize(record, ConfigSerializer.Options));
        foreach (var old in Files().Skip(keep))
        {
            File.Delete(old);
        }
    }

    /// <summary>최신이 먼저.</summary>
    public IReadOnlyList<HistoryEntry> List() =>
        [.. Files().Select(Load).OfType<HistoryRecord>().Select(r => r.Entry)];

    public HistoryRecord? Read(string id)
    {
        // id는 파이프로 들어오므로 파일 이름으로만 쓰이게 확인한다.
        if (string.IsNullOrEmpty(id) || id.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0 || id.Contains("..", StringComparison.Ordinal))
        {
            return null;
        }

        var path = Path.Combine(directory, id + ".json");
        return File.Exists(path) ? Load(path) : null;
    }

    /// <summary>id가 시각 순으로 정렬되게 만든다(최신이 먼저 오도록 내림차순으로 읽는다).</summary>
    public static string NewId(DateTimeOffset at) =>
        at.UtcDateTime.ToString("yyyyMMdd'T'HHmmssfff'Z'", System.Globalization.CultureInfo.InvariantCulture) + "-" + Guid.NewGuid().ToString("N")[..6];

    private IEnumerable<string> Files() =>
        Directory.Exists(directory)
            ? Directory.GetFiles(directory, "*.json").OrderDescending(StringComparer.Ordinal)
            : [];

    private static HistoryRecord? Load(string path) =>
        JsonSerializer.Deserialize<HistoryRecord>(File.ReadAllText(path), ConfigSerializer.Options);
}

/// <summary>임시 파일에 쓰고 바꿔 끼운다. 도중에 꺼져도 반쯤 쓴 파일이 남지 않는다.</summary>
internal static class AtomicFile
{
    public static void Write(string path, string text)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        var temp = path + ".tmp";
        File.WriteAllText(temp, text);
        File.Move(temp, path, overwrite: true);
    }

    /// <summary>text가 null이면 파일을 지운다(원래 없던 파일로 되돌리기).</summary>
    public static void Restore(string path, string? text)
    {
        if (text is null)
        {
            File.Delete(path);
        }
        else
        {
            Write(path, text);
        }
    }

    public static string? ReadOrNull(string path) => File.Exists(path) ? File.ReadAllText(path) : null;
}

/// <summary>
/// [유지]를 기다리는 설정 변경. 서비스가 도중에 꺼져도 되돌릴 수 있게 pending.json에 먼저 쓴다.
/// 확인 창 복원 때 설정 파일도 이전 내용으로 돌린다(3단계 열린 질문 1).
/// </summary>
internal sealed record PendingChange
{
    public Guid? ApplyId { get; init; }

    public bool FilesChanged { get; init; }

    public string? PreviousConfig { get; init; }

    public string? PreviousLocal { get; init; }

    public IReadOnlyList<string> PreviousSkipped { get; init; } = [];

    public HistoryRecord? Record { get; init; }
}
