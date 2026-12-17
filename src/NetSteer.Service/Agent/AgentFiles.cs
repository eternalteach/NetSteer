using System.Text.Json;
using NetSteer.Contracts.Agent;
using NetSteer.Core.Configuration;

namespace NetSteer.Service.Agent;

/// <summary>
/// 에이전트가 PC에 남기는 것: 등록 상태와 보낼 명령 결과(agent\state.json), 실행한 명령 id(agent\executed-commands.json),
/// 설치 때 넣는 등록 토큰(enrollment-token.txt, 서버가 받으면 지운다).
/// </summary>
public sealed class AgentFiles(string root)
{
    public string StatePath => Path.Combine(root, "agent", "state.json");

    public string ExecutedPath => Path.Combine(root, "agent", "executed-commands.json");

    public string TokenPath => Path.Combine(root, "enrollment-token.txt");

    public AgentState LoadState() => Read<AgentState>(StatePath) ?? new AgentState();

    public void SaveState(AgentState state) => AtomicFile.Write(StatePath, JsonSerializer.Serialize(state, ConfigSerializer.Options));

    public string? ReadToken()
    {
        if (!File.Exists(TokenPath))
        {
            return null;
        }

        var token = File.ReadAllText(TokenPath).Trim();
        return token.Length == 0 ? null : token;
    }

    public void DeleteToken() => File.Delete(TokenPath);

    internal static T? Read<T>(string path) =>
        File.Exists(path) ? JsonSerializer.Deserialize<T>(File.ReadAllText(path), ConfigSerializer.Options) : default;
}

/// <summary>등록 상태. 인증서와 키 자체는 <see cref="NetSteer.Platform.IDeviceIdentity"/>에 있고 여기에는 이름만 둔다.</summary>
public sealed record AgentState
{
    public Guid? DeviceId { get; init; }

    public string? KeyName { get; init; }

    public string? CertificateThumbprint { get; init; }

    /// <summary>갱신 중 만든 새 키. 새 인증서를 받으면 KeyName이 된다.</summary>
    public string? RenewalKeyName { get; init; }

    /// <summary>갱신 전 키와 인증서. 새 인증서로 처음 체크인에 성공하면 지운다.</summary>
    public string? PreviousKeyName { get; init; }

    public string? PreviousThumbprint { get; init; }

    /// <summary>서버가 거절한 토큰의 해시. 같은 토큰으로 다시 요청하지 않는다.</summary>
    public string? RefusedTokenHash { get; init; }

    /// <summary>아직 서버에 보내지 못한 명령 결과.</summary>
    public IReadOnlyList<CommandResult> PendingResults { get; init; } = [];
}

public sealed record ExecutedCommand(Guid Id, DateTimeOffset At);

/// <summary>실행한 명령 id(설계 "같은 명령 재사용 거부"). 30일 보관한다. 명령은 최대 24시간 유효해 그 뒤에는 기한으로도 거부된다.</summary>
public sealed class ExecutedCommands(string path)
{
    public static readonly TimeSpan Retention = TimeSpan.FromDays(30);

    public IReadOnlySet<Guid> Ids(DateTimeOffset now) => Load(now).Select(e => e.Id).ToHashSet();

    /// <summary>실행하기 전에 먼저 남긴다. 실행 중 꺼져도 다시 실행하지 않는다.</summary>
    public void Add(Guid id, DateTimeOffset now)
    {
        var entries = Load(now).Where(e => e.Id != id).Append(new ExecutedCommand(id, now)).ToList();
        AtomicFile.Write(path, JsonSerializer.Serialize(entries, ConfigSerializer.Options));
    }

    private List<ExecutedCommand> Load(DateTimeOffset now) =>
        (AgentFiles.Read<List<ExecutedCommand>>(path) ?? []).Where(e => now - e.At < Retention).ToList();
}
