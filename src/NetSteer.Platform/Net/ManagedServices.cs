using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

namespace NetSteer.Platform.Net;

/// <summary>확인 대상 tcp://host:port에 TCP 연결이 되는지 본다.</summary>
public sealed class TcpProbe : IProbe
{
    public async Task<bool> TryConnectAsync(Uri target, TimeSpan timeout, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(target);
        if (target.Scheme != "tcp" || target.Port <= 0)
        {
            throw new ArgumentException($"확인 대상은 tcp://주소:포트 형식이어야 함: {target}", nameof(target));
        }

        using var timer = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timer.CancelAfter(timeout);
        using var client = new TcpClient();
        try
        {
            await client.ConnectAsync(target.IdnHost, target.Port, timer.Token).ConfigureAwait(false);
            return true;
        }
        catch (SocketException)
        {
            return false;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return false; // 시간 초과는 연결 실패로 본다.
        }
    }
}

/// <summary>Windows DNS 클라이언트로 해석한다. NRPT가 있으면 그 도메인은 지정한 망의 DNS로 간다.</summary>
public sealed class SystemDomainResolver : IDomainResolver
{
    public async Task<IReadOnlyList<IPAddress>> ResolveAsync(string domain, CancellationToken cancellationToken) =>
        await Dns.GetHostAddressesAsync(domain, cancellationToken).ConfigureAwait(false);
}

/// <summary>지금 연결된 RDP(3389)·SSH(22) 접속의 상대 주소.</summary>
public sealed class TcpRemoteSessions : IRemoteSessions
{
    private static readonly int[] RemotePorts = [3389, 22];

    public IReadOnlyList<IPAddress> ActiveRemotePeers() =>
        Peers(IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpConnections());

    public static IReadOnlyList<IPAddress> Peers(IEnumerable<TcpConnectionInformation> connections) =>
        connections
            .Where(c => c.State == TcpState.Established && RemotePorts.Contains(c.LocalEndPoint.Port))
            .Select(c => c.RemoteEndPoint.Address.IsIPv4MappedToIPv6 ? c.RemoteEndPoint.Address.MapToIPv4() : c.RemoteEndPoint.Address)
            .Distinct()
            .ToList();
}
