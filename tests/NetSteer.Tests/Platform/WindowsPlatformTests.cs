using System.IO.Pipes;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;
using NetSteer.Core.Addressing;
using NetSteer.Core.Configuration;
using NetSteer.Core.Host;
using NetSteer.Core.Planning;
using NetSteer.Platform.Net;
using NetSteer.Platform.Windows;
using NetSteer.Service;
using NetSteer.Service.Host;
using NetSteer.Service.Pipe;
using NetSteer.Tests.Support;

namespace NetSteer.Tests.Platform;

/// <summary>
/// 실제 Windows API 시험. 문서용 주소 대역(198.51.100.0/24, 192.0.2.0/24)과 "NetSteer:CI" 이름만 쓰고,
/// 만든 것은 finally에서 지운다. GitHub Actions windows-latest(관리자 권한)에서 돈다.
/// </summary>
[SupportedOSPlatform("windows")]
public class WindowsPlatformTests
{
    private static readonly IpPrefix CiPrefix = IpPrefix.Parse("198.51.100.0/24");

    [WindowsFact]
    public void Native_structures_have_the_windows_sizes()
    {
        Assert.Equal(28, Marshal.SizeOf<SockAddrInet>());
        Assert.Equal(104, Marshal.SizeOf<MibIpForwardRow2>());
        Assert.Equal(168, Marshal.SizeOf<MibIpInterfaceRow>());
        Assert.Equal(88, Marshal.SizeOf<MibIpNetRow2>());
        Assert.Equal(532, Marshal.SizeOf<WlanNative.InterfaceInfo>());
    }

    [WindowsFact]
    public void Host_reader_sees_an_up_adapter_with_ipv4()
    {
        var host = WindowsPlatform.Create().Host.ReadHost();

        var adapter = UpIpv4Adapter(host);
        Assert.NotEqual(0UL, adapter.Luid);
        Assert.NotEqual(0, adapter.Ipv4Metric);
    }

    [WindowsFact]
    public void Route_is_added_listed_and_removed_in_the_active_store()
    {
        var platform = WindowsPlatform.Create();
        var adapter = UpIpv4Adapter(platform.Host.ReadHost());
        var route = new RouteItem(CiPrefix, adapter.Id, null, 250, "CI");
        try
        {
            platform.Routes.Add(route);
            Assert.Contains(platform.Routes.List(), r => r.Key == route.Key);
        }
        finally
        {
            platform.Routes.Remove(route);
        }

        Assert.DoesNotContain(platform.Routes.List(), r => r.Key == route.Key);
    }

    [WindowsFact]
    public async Task Route_change_raises_the_change_notice()
    {
        var platform = WindowsPlatform.Create();
        var adapter = UpIpv4Adapter(platform.Host.ReadHost());
        var route = new RouteItem(CiPrefix, adapter.Id, null, 250, "CI");
        using var notifier = new WindowsChangeNotifier();
        var raised = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        notifier.Changed += (_, _) => raised.TrySetResult();
        try
        {
            platform.Routes.Add(route);
            var finished = await Task.WhenAny(raised.Task, Task.Delay(TimeSpan.FromSeconds(10)));
            Assert.Same(raised.Task, finished);
        }
        finally
        {
            platform.Routes.Remove(route);
        }
    }

    [WindowsFact]
    public void Metric_can_be_pinned_and_put_back()
    {
        var platform = WindowsPlatform.Create();
        var adapter = UpIpv4Adapter(platform.Host.ReadHost());
        var before = platform.Metrics.Read(adapter.Id, AddressFamily.InterNetwork);
        try
        {
            platform.Metrics.Pin(adapter.Id, AddressFamily.InterNetwork, before.Metric);
            var pinned = platform.Metrics.Read(adapter.Id, AddressFamily.InterNetwork);
            Assert.False(pinned.Automatic);
            Assert.Equal(before.Metric, pinned.Metric);
        }
        finally
        {
            if (before.Automatic)
            {
                platform.Metrics.RestoreAutomatic(adapter.Id, AddressFamily.InterNetwork);
            }
        }

        Assert.Equal(before.Automatic, platform.Metrics.Read(adapter.Id, AddressFamily.InterNetwork).Automatic);
    }

    [WindowsFact]
    public void Firewall_rule_is_added_read_back_and_removed()
    {
        var firewall = new WindowsFirewallStore();
        var item = new FirewallItem("NetSteer:CI", @"C:\netsteer-ci\none.exe", null, [CiPrefix], "CI");
        Assert.True(firewall.LocalRulesApply());
        try
        {
            firewall.Upsert(item);
            Assert.Contains(firewall.ListOwned(), f => f.SameValueAs(item));
        }
        finally
        {
            firewall.Remove(item.Name);
        }

        Assert.DoesNotContain(firewall.ListOwned(), f => f.Key == item.Key);
    }

    [WindowsFact]
    public void Nrpt_rule_is_added_read_back_and_removed()
    {
        var nrpt = new WindowsNrptStore();
        var item = new NrptItem(".netsteer-ci.invalid", [IPAddress.Parse("192.0.2.53")], "CI");
        Assert.False(nrpt.GroupPolicyNrptPresent());
        try
        {
            nrpt.Upsert(item);
            Assert.Contains(nrpt.ListOwned(), n => n.SameValueAs(item));
            nrpt.Remove(item.Namespace);
        }
        catch (Microsoft.Management.Infrastructure.CimException ex)
        {
            // 실패하면 실제 WMI 클래스 모양을 남겨 다음 수정에 쓴다.
            throw new InvalidOperationException(ex.Message + "\n" + DescribeNrptClasses(), ex);
        }

        Assert.DoesNotContain(nrpt.ListOwned(), n => n.Key == item.Key);
    }

    [WindowsFact]
    public void Best_route_to_an_internet_address_leaves_through_an_adapter_with_a_gateway()
    {
        var host = WindowsPlatform.Create().Host.ReadHost();
        var best = new WindowsBestRoute(new WindowsMetricStore()).Find(IPAddress.Parse("1.1.1.1"));

        Assert.NotNull(best);
        Assert.Contains(host.Adapters, a => a.Id == best.AdapterId && a.Gateways.Count > 0);
        Assert.True(best.Metric > 0);
    }

    [TpmFact]
    public void Tpm_key_signs_a_policy_the_device_accepts_and_cannot_be_exported()
    {
        var store = new TpmSigningKeyStore();
        var name = "ci-" + Guid.NewGuid().ToString("N")[..12];
        var info = store.Create(name);
        try
        {
            using var key = store.Open(name);
            var envelope = NetSteer.Contracts.Signing.EnvelopeSigner.Sign(new NetSteer.Contracts.Signing.PolicyDocument { Group = "ci", Version = 1, Settings = EngineFixture.LabConfig() }, key);
            var trusted = new NetSteer.Contracts.Signing.TrustedKeys([NetSteer.Contracts.Signing.TrustedKey.FromSpki(info.PublicKeySpki)], []);

            Assert.True(NetSteer.Contracts.Signing.SignatureVerifier.VerifyPolicy(envelope, trusted, "ci", 0).Ok);
            Assert.Throws<System.Security.Cryptography.CryptographicException>(() => key.ExportParameters(includePrivateParameters: true));
            Assert.Throws<InvalidOperationException>(() => store.Create(name));
        }
        finally
        {
            TpmSigningKeyStore.Delete(name);
        }
    }

    [WindowsFact]
    public void Remote_sessions_can_be_listed()
    {
        Assert.NotNull(new TcpRemoteSessions().ActiveRemotePeers());
    }

    [WindowsFact]
    public async Task Pipe_server_identifies_the_caller_from_its_token()
    {
        using var f = new EngineFixture();
        using var engine = f.CreateEngine();
        var audit = new System.Collections.Concurrent.ConcurrentQueue<string>();
        var dispatcher = new PipeDispatcher(engine, new Diagnostics(f.Platform.Services()), audit.Enqueue);
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        var name = "NetSteer-CI-" + Guid.NewGuid().ToString("N");
        var server = new PipeServer(dispatcher, audit.Enqueue, name).RunAsync(stop.Token);
        try
        {
            var status = await SendAsync(name, new PipeRequest(PipeRequestKind.Status), audit, stop.Token);
            var apply = await SendAsync(name, new PipeRequest(PipeRequestKind.Apply), audit, stop.Token);

            Assert.True(status.Ok, status.Error + " | " + string.Join(" | ", audit));
            using var me = WindowsIdentity.GetCurrent();
            Assert.Contains(audit, a => a.Contains(me.Name, StringComparison.OrdinalIgnoreCase));
            Assert.Equal(new WindowsPrincipal(me).IsInRole(WindowsBuiltInRole.Administrator), apply.Ok);
        }
        finally
        {
            await stop.CancelAsync();
            await server.WaitAsync(TimeSpan.FromSeconds(10));
        }
    }

    [WindowsFact]
    public async Task Settings_app_client_saves_and_keeps_settings_through_the_real_pipe()
    {
        using var h = await ServiceHarness.StartAsync();
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        var name = "NetSteer-CI-" + Guid.NewGuid().ToString("N");
        var server = new PipeServer(h.Dispatcher, new System.Collections.Concurrent.ConcurrentQueue<string>().Enqueue, name).RunAsync(stop.Token);
        try
        {
            var client = new NetSteer.App.Core.PipeClient(name, TimeSpan.FromSeconds(10));
            var draft = new NetSteer.App.Core.SettingsDraft();
            draft.Load(await client.SendAsync(new PipeRequest(PipeRequestKind.ReadSettings), stop.Token));
            new NetSteer.App.Core.RulesViewModel(draft).Save(
                new Rule { Name = "장비", Type = RuleType.Destination, Targets = ["10.40.0.0/16"], Action = RuleAction.Route, Use = "home" }, null);
            var countdown = new NetSteer.App.Core.ConfirmCountdown(client, h.F.Time);
            var preview = new NetSteer.App.Core.PreviewViewModel(client, draft, countdown);

            await preview.ApplyAsync(stop.Token);
            await countdown.KeepAsync(stop.Token);

            using var me = WindowsIdentity.GetCurrent();
            if (new WindowsPrincipal(me).IsInRole(WindowsBuiltInRole.Administrator))
            {
                Assert.Equal(NetSteer.App.Core.ConfirmState.Kept, countdown.State);
                Assert.Equal(2, h.Files.LoadConfig().Rules.Count);
            }
            else
            {
                Assert.Contains("관리자 권한", preview.Message, StringComparison.Ordinal);
            }
        }
        finally
        {
            await stop.CancelAsync();
            await server.WaitAsync(TimeSpan.FromSeconds(10));
        }
    }

    [WindowsFact]
    public async Task Settings_app_client_reports_a_stopped_service_instead_of_hanging()
    {
        var client = new NetSteer.App.Core.PipeClient("NetSteer-CI-missing-" + Guid.NewGuid().ToString("N"), TimeSpan.FromMilliseconds(300));
        var started = DateTime.UtcNow;

        await Assert.ThrowsAsync<NetSteer.App.Core.ServiceUnavailableException>(() => client.SendAsync(new PipeRequest(PipeRequestKind.Status), CancellationToken.None));

        Assert.True(DateTime.UtcNow - started < TimeSpan.FromSeconds(5));
    }

    private static async Task<PipeResponse> SendAsync(string name, PipeRequest request, System.Collections.Concurrent.ConcurrentQueue<string> audit, CancellationToken cancellationToken)
    {
        using var client = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification);
        await client.ConnectAsync(cancellationToken);
        var reading = PipeProtocol.ReadAsync<PipeResponse>(client, cancellationToken);
        await PipeProtocol.WriteAsync(client, request, cancellationToken);
        var response = await reading;
        if (response is null)
        {
            await Task.Delay(TimeSpan.FromSeconds(1), cancellationToken); // 서버 기록이 큐에 들어올 시간
            throw new InvalidDataException("응답 없음: " + string.Join(" | ", audit));
        }

        return response;
    }

    private static string DescribeNrptClasses()
    {
        using var session = Microsoft.Management.Infrastructure.CimSession.Create(null);
        var lines = new List<string>();
        foreach (var c in session.EnumerateClasses(@"root\Microsoft\Windows\DNS").Where(c => c.CimSystemProperties.ClassName.Contains("Nrpt", StringComparison.OrdinalIgnoreCase)))
        {
            lines.Add(c.CimSystemProperties.ClassName + ": " + string.Join(", ", c.CimClassMethods.Select(m =>
                m.Name + "(" + string.Join(", ", m.Parameters.Select(p => p.Name + ":" + p.CimType)) + ")")));
        }

        return string.Join("\n", lines);
    }

    private static AdapterState UpIpv4Adapter(HostSnapshot host) =>
        host.Adapters.FirstOrDefault(a => a.IsUp && a.Kind != AdapterKind.Vpn && a.HasAddress(AddressFamily.InterNetwork) && a.Gateways.Count > 0)
        ?? throw new InvalidOperationException("게이트웨이가 있는 IPv4 어댑터가 없음");
}
