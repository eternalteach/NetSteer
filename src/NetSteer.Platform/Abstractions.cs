using System.Net;
using System.Net.Sockets;
using NetSteer.Core.Host;
using NetSteer.Core.Planning;

namespace NetSteer.Platform;

/// <summary>지금 PC 상태(어댑터, NLA 분류, VPN, 방화벽 로컬 규칙 병합 여부)를 읽는다.</summary>
public interface IHostReader
{
    HostSnapshot ReadHost();
}

/// <summary>
/// 라우팅 표의 활성 저장소. List는 NetSteer가 만들지 않은 경로까지 모두 돌려준다(Rule은 빈 문자열).
/// Windows 경로에는 표식을 달 수 없어, 무엇이 NetSteer 것인지는 서비스의 저널이 안다.
/// </summary>
public interface IRouteStore
{
    IReadOnlyList<RouteItem> List();

    void Add(RouteItem route);

    void Remove(RouteItem route);
}

/// <summary>인터페이스 메트릭과 자동 메트릭 여부.</summary>
public readonly record struct InterfaceMetric(int Metric, bool Automatic);

public interface IMetricStore
{
    InterfaceMetric Read(Guid adapterId, AddressFamily family);

    void Pin(Guid adapterId, AddressFamily family, int metric);

    void RestoreAutomatic(Guid adapterId, AddressFamily family);
}

/// <summary>로컬 NRPT. ListOwned는 표시 이름이 "NetSteer:"로 시작하는 규칙만.</summary>
public interface INrptStore
{
    IReadOnlyList<NrptItem> ListOwned();

    void Upsert(NrptItem item);

    void Remove(string ns);

    /// <summary>그룹 정책 NRPT가 있으면 Windows가 로컬 NRPT를 쓰지 않는다.</summary>
    bool GroupPolicyNrptPresent();
}

/// <summary>Windows 방화벽. ListOwned는 이름이 "NetSteer:"로 시작하는 규칙만.</summary>
public interface IFirewallStore
{
    IReadOnlyList<FirewallItem> ListOwned();

    void Upsert(FirewallItem item);

    void Remove(string name);

    /// <summary>그룹 정책이 로컬 방화벽 규칙 병합을 막으면 false.</summary>
    bool LocalRulesApply();
}

/// <summary>경로·인터페이스·주소 변경 알림.</summary>
public interface IChangeNotifier
{
    event EventHandler? Changed;
}

/// <summary>확인 대상(tcp://host:port)에 연결해 본다.</summary>
public interface IProbe
{
    Task<bool> TryConnectAsync(Uri target, TimeSpan timeout, CancellationToken cancellationToken);
}

public interface IDomainResolver
{
    Task<IReadOnlyList<IPAddress>> ResolveAsync(string domain, CancellationToken cancellationToken);
}

/// <summary>지금 연결된 원격 접속(RDP 3389, SSH 22)의 상대 주소.</summary>
public interface IRemoteSessions
{
    IReadOnlyList<IPAddress> ActiveRemotePeers();
}

public interface IDhcp
{
    void Renew(Guid adapterId);
}

/// <summary>서비스가 쓰는 Windows 기능 묶음.</summary>
public sealed record PlatformServices(
    IHostReader Host,
    IRouteStore Routes,
    IMetricStore Metrics,
    INrptStore Nrpt,
    IFirewallStore Firewall,
    IProbe Probe,
    IDomainResolver Resolver,
    IRemoteSessions RemoteSessions,
    IDhcp Dhcp);
