using System.Security.Cryptography;
using NetSteer.Contracts.Signing;
using NetSteer.Core;
using NetSteer.Core.Configuration;
using NetSteer.Service;
using NetSteer.Tests.Support;

namespace NetSteer.Tests.Service;

public sealed class ServiceLoopTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "netsteer-tests", Guid.NewGuid().ToString("N"));
    private readonly string _share = Path.Combine(Path.GetTempPath(), "netsteer-tests", Guid.NewGuid().ToString("N"), "team-a.policy.json");
    private readonly ECDsa _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly EngineFixture _f = new();
    private readonly List<string> _log = [];

    public ServiceLoopTests()
    {
        Directory.CreateDirectory(_root);
        Directory.CreateDirectory(Path.GetDirectoryName(_share)!);
    }

    public void Dispose()
    {
        _key.Dispose();
        _f.Dispose();
        foreach (var dir in new[] { _root, Path.GetDirectoryName(_share)! })
        {
            if (Directory.Exists(dir))
            {
                Directory.Delete(dir, recursive: true);
            }
        }
    }

    private ServiceFiles Files => new(_root);

    private ServiceLoop Loop() => new(Files, _f.Platform.Services(), _f.Time, location => new FilePolicySource(location), _log.Add);

    private void WriteManagedPc()
    {
        var pc = new NetSteerConfig { Management = new ManagementSettings { Mode = ManagementMode.Managed, Group = "team-a", PolicyUrl = _share, RefreshMinutes = 15 } };
        File.WriteAllText(Files.ConfigPath, ConfigSerializer.Serialize(pc));
        Directory.CreateDirectory(Files.KeysDirectory);
        File.WriteAllText(Path.Combine(Files.KeysDirectory, "admin.pub"), Convert.ToBase64String(_key.ExportSubjectPublicKeyInfo()));
    }

    private void Publish(long version, NetSteerConfig settings) =>
        File.WriteAllText(_share, EnvelopeSigner.Sign(new PolicyDocument { Group = "team-a", Version = version, Settings = settings }, _key).ToJson());

    [Fact]
    public void Missing_files_mean_an_empty_standalone_pc()
    {
        Assert.Equal(new NetSteerConfig().Rules, Files.LoadConfig().Rules);
        Assert.Null(Files.LoadConfig().Management);
        Assert.Empty(Files.LoadLocal().Rules);
        Assert.Empty(Files.LoadKeys());
        Assert.Equal(NetSteer.Core.Planning.ProtectedList.Defaults.Apps, Files.LoadProtected().Apps);
    }

    [Fact]
    public async Task Standalone_start_applies_the_pc_config()
    {
        File.WriteAllText(Files.ConfigPath, ConfigSerializer.Serialize(EngineFixture.LabConfig()));
        using var loop = Loop();

        await loop.StartAsync(CancellationToken.None);

        Assert.Single(_f.Platform.RouteTable);
    }

    [Fact]
    public async Task Managed_start_fetches_the_signed_policy_and_applies_it()
    {
        WriteManagedPc();
        Publish(1, EngineFixture.LabConfig());
        using var loop = Loop();

        await loop.StartAsync(CancellationToken.None);

        Assert.Single(_f.Platform.RouteTable);
        Assert.Empty(loop.Settings.Warnings);
    }

    [Fact]
    public async Task Managed_start_without_a_policy_applies_nothing_and_logs_why()
    {
        WriteManagedPc();
        using var loop = Loop();

        await loop.StartAsync(CancellationToken.None);

        Assert.Empty(_f.Platform.RouteTable);
        Assert.Contains(loop.Settings.Warnings, w => w.Code == IssueCode.PolicyNotReceived);
        Assert.Contains(_log, l => l.Contains("정책을 받지 못함", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Newer_policy_is_picked_up_at_the_refresh_interval()
    {
        WriteManagedPc();
        Publish(1, new NetSteerConfig { Networks = EngineFixture.LabConfig().Networks, Primary = EngineFixture.LabConfig().Primary, Options = EngineFixture.LabConfig().Options });
        using var loop = Loop();
        await loop.StartAsync(CancellationToken.None);
        Assert.Empty(_f.Platform.RouteTable);

        Publish(2, EngineFixture.LabConfig());
        await loop.TickAsync(CancellationToken.None);
        Assert.Empty(_f.Platform.RouteTable); // 아직 간격 전

        _f.Time.Advance(TimeSpan.FromMinutes(15));
        await loop.TickAsync(CancellationToken.None);

        Assert.Single(_f.Platform.RouteTable);
    }

    [Fact]
    public async Task Network_change_runs_a_cycle_after_the_debounce_window()
    {
        File.WriteAllText(Files.ConfigPath, ConfigSerializer.Serialize(EngineFixture.LabConfig()));
        using var loop = Loop();
        await loop.StartAsync(CancellationToken.None);
        _f.Platform.RouteTable.Clear(); // 다른 프로그램이 경로를 지움
        _f.Time.Advance(TimeSpan.FromSeconds(5));

        loop.Debouncer.Signal();
        _f.Time.Advance(TimeSpan.FromSeconds(3));
        await loop.TickAsync(CancellationToken.None);

        Assert.Single(_f.Platform.RouteTable);
    }
}
