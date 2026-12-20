using System.Net.Sockets;
using NetSteer.Core.Configuration;
using NetSteer.Core.Host;

namespace NetSteer.Core.Planning;

/// <summary>설정과 지금 PC 상태로 있어야 할 상태를 계산한다(설계 "적용 순서" 1~2).</summary>
public static class Planner
{
    public const int PrimaryMetric = 5;
    public const int OtherMetricBase = 100;
    public const int OtherMetricStep = 10;
    public const int UnlistedMetric = 500;

    /// <summary>어떤 망에도 맞지 않는 어댑터. 모든 망보다 뒤에 오게 해 Windows 어댑터 목록 순서도 NetSteer 순서를 따른다.</summary>
    public const int UnmanagedMetric = 900;

    /// <summary>NetSteer가 넣는 대역 경로의 경로 메트릭. 가장 긴 일치가 먼저라 값은 같은 대역끼리만 의미가 있다.</summary>
    public const int RouteMetric = 10;

    public static Plan Compute(NetSteerConfig config, HostSnapshot host, ProtectedList protectedList)
    {
        ArgumentNullException.ThrowIfNull(config);
        ArgumentNullException.ThrowIfNull(host);
        ArgumentNullException.ThrowIfNull(protectedList);
        return new PlanBuilder(config, host, protectedList).Build();
    }

    internal static IEnumerable<AddressFamily> Families(NetSteerConfig config) =>
        config.Options.Ipv6 ? [AddressFamily.InterNetwork, AddressFamily.InterNetworkV6] : [AddressFamily.InterNetwork];
}
