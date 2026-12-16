using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using NetSteer.Platform.Net;

namespace NetSteer.Tests.Platform;

public class ManagedPlatformTests
{
    [Fact]
    public async Task Probe_connects_to_listening_port()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        var ok = await new TcpProbe().TryConnectAsync(new Uri($"tcp://127.0.0.1:{port}"), TimeSpan.FromSeconds(2), CancellationToken.None);

        Assert.True(ok);
    }

    [Fact]
    public async Task Probe_fails_on_closed_port()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();

        var ok = await new TcpProbe().TryConnectAsync(new Uri($"tcp://127.0.0.1:{port}"), TimeSpan.FromSeconds(2), CancellationToken.None);

        Assert.False(ok);
    }

    [Fact]
    public async Task Probe_rejects_non_tcp_target()
    {
        await Assert.ThrowsAsync<ArgumentException>(() =>
            new TcpProbe().TryConnectAsync(new Uri("http://example.com"), TimeSpan.FromSeconds(1), CancellationToken.None));
    }

    [Fact]
    public void Remote_sessions_are_established_rdp_and_ssh_peers()
    {
        var peer = IPAddress.Parse("10.0.0.9");
        var connections = new[]
        {
            Conn(3389, "10.0.0.9", TcpState.Established),
            Conn(22, "10.0.0.10", TcpState.TimeWait),
            Conn(443, "10.0.0.11", TcpState.Established),
            Conn(22, "10.0.0.9", TcpState.Established),
        };

        Assert.Equal([peer], TcpRemoteSessions.Peers(connections));
    }

    private static FakeConnection Conn(int localPort, string remote, TcpState state) =>
        new(new IPEndPoint(IPAddress.Parse("10.0.0.2"), localPort), new IPEndPoint(IPAddress.Parse(remote), 50000), state);

    private sealed class FakeConnection(IPEndPoint local, IPEndPoint remote, TcpState state) : TcpConnectionInformation
    {
        public override IPEndPoint LocalEndPoint => local;

        public override IPEndPoint RemoteEndPoint => remote;

        public override TcpState State => state;
    }
}
