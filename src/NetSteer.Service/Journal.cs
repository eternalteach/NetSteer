using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Serialization;
using NetSteer.Core.Configuration;
using NetSteer.Core.Planning;

namespace NetSteer.Service;

public enum JournalState
{
    Idle,

    /// <summary>바꾸는 중. 이 상태로 서비스가 다시 시작되면 되돌리기부터 한다.</summary>
    Applying,

    /// <summary>사용자 적용 뒤 [유지]를 기다리는 중.</summary>
    AwaitingConfirm,
    Committed,
    RolledBack,
}

public enum UndoKind
{
    RemoveRoute,
    AddRoute,
    RestoreMetric,
    UpsertNrpt,
    RemoveNrpt,
    UpsertFirewall,
    RemoveFirewall,
}

/// <summary>바꾸기 전 메트릭 값(자동 메트릭 여부 포함).</summary>
public sealed record MetricSnapshot(Guid AdapterId, AddressFamily Family, int Metric, bool Automatic);

/// <summary>변경 하나를 되돌리는 방법. 적용 순서대로 쌓고 거꾸로 실행한다.</summary>
public sealed record UndoStep(UndoKind Kind)
{
    public RouteItem? Route { get; init; }

    public MetricSnapshot? Metric { get; init; }

    public NrptItem? Nrpt { get; init; }

    public FirewallItem? Firewall { get; init; }
}

/// <summary>저널 파일에 쓰는 내용.</summary>
public sealed record JournalData
{
    public JournalState State { get; init; }

    public Guid? ApplyId { get; init; }

    public DateTimeOffset? ConfirmDeadline { get; init; }

    public IReadOnlyList<UndoStep> Undo { get; init; } = [];

    /// <summary>NetSteer가 넣어 확정한 경로. Windows 경로에는 표식이 없어 이것으로 내 것을 안다.</summary>
    public IReadOnlyList<RouteItem> OwnedRoutes { get; init; } = [];

    /// <summary>확인을 기다리는 적용이 확정되면 OwnedRoutes가 될 값.</summary>
    public IReadOnlyList<RouteItem> PendingRoutes { get; init; } = [];

    public IReadOnlyList<MetricItem> PendingMetrics { get; init; } = [];

    /// <summary>NetSteer가 고정해 확정한 메트릭.</summary>
    public IReadOnlyList<MetricItem> OwnedMetrics { get; init; } = [];

    /// <summary>경로 키별로 남이 연속으로 지운 횟수.</summary>
    public IReadOnlyDictionary<string, int> RouteRemovals { get; init; } = new Dictionary<string, int>();

    /// <summary>경로 다툼으로 멈춘 규칙.</summary>
    public IReadOnlyList<string> StoppedRules { get; init; } = [];

    public bool Paused { get; init; }

    public string? LastReason { get; init; }
}

/// <summary>
/// C:\ProgramData\NetSteer\journal\journal.json. 쓸 때마다 임시 파일에 쓰고 바꿔 끼워, 도중에 꺼져도 앞의 내용이 남는다.
/// </summary>
public sealed class Journal
{
    private static readonly JsonSerializerOptions JsonOptions = new(ConfigSerializer.Options)
    {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Skip,
    };

    private readonly string _path;

    private Journal(string path, JournalData data)
    {
        _path = path;
        Data = data;
    }

    public JournalData Data { get; private set; }

    public JournalState State => Data.State;

    public static Journal Open(string path)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        if (!File.Exists(path))
        {
            return new Journal(path, new JournalData());
        }

        var data = JsonSerializer.Deserialize<JournalData>(File.ReadAllText(path), JsonOptions)
            ?? throw new InvalidDataException($"저널 파일이 비어 있습니다: {path}");
        return new Journal(path, data);
    }

    public void Update(Func<JournalData, JournalData> change)
    {
        ArgumentNullException.ThrowIfNull(change);
        Data = change(Data);
        Save();
    }

    private void Save()
    {
        var dir = Path.GetDirectoryName(Path.GetFullPath(_path))!;
        Directory.CreateDirectory(dir);
        var temp = _path + ".tmp";
        File.WriteAllText(temp, JsonSerializer.Serialize(Data, JsonOptions));
        File.Move(temp, _path, overwrite: true);
    }
}
