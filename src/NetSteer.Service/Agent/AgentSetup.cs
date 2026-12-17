using NetSteer.Core.Configuration;
using NetSteer.Platform;

namespace NetSteer.Service.Agent;

/// <summary>설정에서 에이전트를 만든다. 관리 모드이고 서버 주소와 서버 확인 값이 있을 때만 만든다.</summary>
public static class AgentSetup
{
    /// <summary>에이전트를 쓰지 않으면 null. 쓰려 했는데 설정이 모자라면 problem에 이유가 있다.</summary>
    public static ServerConnection? Connect(ManagementSettings? management, out string? problem)
    {
        problem = null;
        if (management is not { Mode: ManagementMode.Managed } || string.IsNullOrWhiteSpace(management.ServerUrl))
        {
            return null;
        }

        if (string.IsNullOrWhiteSpace(management.Group))
        {
            problem = "서버 주소가 있지만 정책 그룹이 없어 서버에 접속하지 않습니다.";
            return null;
        }

        if (!Uri.TryCreate(management.ServerUrl, UriKind.Absolute, out var server) || server.Scheme != Uri.UriSchemeHttps)
        {
            problem = $"서버 주소 \"{management.ServerUrl}\"는 https 주소가 아니어서 접속하지 않습니다.";
            return null;
        }

        return ServerTrust.From(management, out problem) is { } trust ? new ServerConnection(server, trust) : null;
    }

    public static AgentLoop Create(IAgentApi api, IDeviceIdentity identity, IAgentHost host, string root, TimeProvider time, Action<string> log) =>
        new(api, identity, host, new AgentFiles(root), time, log, Environment.MachineName, typeof(AgentSetup).Assembly.GetName().Version?.ToString());
}
