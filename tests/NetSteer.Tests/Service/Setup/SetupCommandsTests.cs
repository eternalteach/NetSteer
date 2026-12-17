using System.Security.Cryptography;
using System.Text.Json;
using NetSteer.Core.Planning;
using NetSteer.Service;
using NetSteer.Service.Agent;
using NetSteer.Service.Setup;
using NetSteer.Tests.Support;

namespace NetSteer.Tests.Service.Setup;

/// <summary>NetSteer.Service.exe setup / reset / uninstall. MSI와 복구 스크립트가 부른다.</summary>
public sealed class SetupCommandsTests : IDisposable
{
    private const string Token = "tok-SECRET-0123456789";

    private readonly string _dir = Path.Combine(Path.GetTempPath(), "netsteer-tests", Guid.NewGuid().ToString("N"));
    private readonly ServiceFiles _files;
    private readonly FakePlatform _platform = new();
    private readonly MemoryDeviceIdentity _identity = new();
    private readonly FakeGroups _groups = new();
    private readonly FakeAccess _access = new();
    private readonly StringWriter _out = new();
    private readonly StringWriter _err = new();
    private readonly string _script;

    public SetupCommandsTests()
    {
        Directory.CreateDirectory(_dir);
        _files = new ServiceFiles(Path.Combine(_dir, "data"));
        _script = Path.Combine(_dir, "Reset-NetSteer.ps1");
        File.WriteAllText(_script, "# 복구 스크립트");
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        File.WriteAllText(Path.Combine(_dir, "team-a.pub"), Convert.ToBase64String(key.ExportSubjectPublicKeyInfo()));
        _platform.Host = Hosts.Of(Hosts.Wired(Ids.Wired, "192.168.0.5/24", "192.168.0.1"));
    }

    public void Dispose()
    {
        _identity.Dispose();
        _out.Dispose();
        _err.Dispose();
        Directory.Delete(_dir, recursive: true);
    }

    private Task<int> RunAsync(string? stdin, params string[] args) =>
        new SetupCommands(new SetupEnvironment(_files, () => _platform.Services(), _identity, _groups, _access, new StringReader(stdin ?? ""), _out, _err, _script))
            .RunAsync(args, CancellationToken.None);

    private string Managed(string operators = "") => JsonSerializer.Serialize(new Dictionary<string, string>
    {
        ["MODE"] = "managed",
        ["GROUP"] = "team-a",
        ["SERVER_URL"] = "https://netsteer.corp.example:8443",
        ["SERVER_PIN"] = new string('a', 64),
        ["ENROLL_TOKEN"] = Token,
        ["POLICY_KEYS"] = "team-a.pub",
        ["OPERATORS"] = operators,
        ["ORIGINAL_DATABASE"] = Path.Combine(_dir, "NetSteer.msi"),
    });

    private string Output => _out.ToString() + _err.ToString();

    [Fact]
    public async Task Setup_takes_values_from_standard_input_and_sets_up_the_pc()
    {
        var code = await RunAsync(Managed(@"CORP\netsteer-ops"), "setup");

        Assert.Equal(0, code);
        Assert.Equal("team-a", _files.LoadConfig().Management!.Group);
        Assert.Equal(["ensure NetSteer Operators", @"add NetSteer Operators CORP\netsteer-ops"], _groups.Calls);
        Assert.Contains(_access.Applied, r => r.Path == _files.Root);
        Assert.DoesNotContain(Token, Output, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Setup_refuses_values_on_the_command_line_without_echoing_them()
    {
        var code = await RunAsync(null, "setup", "ENROLL_TOKEN=" + Token);

        Assert.Equal(2, code);
        Assert.DoesNotContain(Token, Output, StringComparison.Ordinal);
        Assert.False(Directory.Exists(_files.Root));
    }

    [Fact]
    public async Task Setup_with_bad_values_changes_nothing_and_does_not_show_the_token()
    {
        var bad = Managed().Replace("https://", "http://", StringComparison.Ordinal);

        var code = await RunAsync(bad, "setup");

        Assert.Equal(1, code);
        Assert.Empty(_groups.Calls);
        Assert.Empty(_access.Applied);
        Assert.DoesNotContain(Token, Output, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Setup_with_broken_input_fails_without_showing_it()
    {
        var code = await RunAsync("""{ "ENROLL_TOKEN": "tok-SECRET-0123456789" """, "setup");

        Assert.Equal(1, code);
        Assert.DoesNotContain(Token, Output, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Reset_restores_defaults()
    {
        _platform.FirewallTable["NetSteer:막음"] = new FirewallItem("NetSteer:막음", null, null, [], "막음");

        var code = await RunAsync(null, "reset");

        Assert.Equal(0, code);
        Assert.Empty(_platform.FirewallTable);
        Assert.Contains($"metric-auto {Ids.Wired} InterNetwork", _platform.Writes);
    }

    [Fact]
    public async Task Uninstall_restores_defaults_then_removes_device_identity_data_and_group()
    {
        Assert.Equal(0, await RunAsync(Managed(), "setup"));
        var keyName = NetSteer.Platform.DeviceKeyNames.New();
        _identity.CreateKey(keyName).Dispose();
        new AgentFiles(_files.Root).SaveState(new AgentState { KeyName = keyName });
        _platform.FirewallTable["NetSteer:막음"] = new FirewallItem("NetSteer:막음", null, null, [], "막음");
        _groups.Calls.Clear();

        var code = await RunAsync(null, "uninstall");

        Assert.Equal(0, code);
        Assert.Empty(_platform.FirewallTable);
        Assert.Empty(_identity.Keys);
        Assert.False(Directory.Exists(_files.Root));
        Assert.Equal(["delete NetSteer Operators"], _groups.Calls);
    }

    [Fact]
    public async Task Uninstall_keeping_settings_leaves_config_and_keys_but_not_enrollment()
    {
        Assert.Equal(0, await RunAsync(Managed(), "setup"));
        File.WriteAllText(_files.LocalPath, "{}");
        new AgentFiles(_files.Root).SaveState(new AgentState());
        _groups.Calls.Clear();

        var code = await RunAsync(null, "uninstall", "--keep-settings");

        Assert.Equal(0, code);
        Assert.True(File.Exists(_files.ConfigPath));
        Assert.True(File.Exists(_files.LocalPath));
        Assert.Single(_files.LoadKeys());
        Assert.False(File.Exists(new AgentFiles(_files.Root).TokenPath));
        Assert.False(Directory.Exists(Path.Combine(_files.Root, "agent")));
        Assert.Empty(_groups.Calls);
    }

    [Fact]
    public async Task Uninstall_that_cannot_restore_defaults_keeps_the_journal_and_leaves_the_recovery_script()
    {
        Assert.Equal(0, await RunAsync(Managed(), "setup"));
        _platform.FirewallTable["NetSteer:막음"] = new FirewallItem("NetSteer:막음", null, null, [], "막음");
        _platform.FailOn = w => w.StartsWith("fw-", StringComparison.Ordinal);

        var code = await RunAsync(null, "uninstall");

        Assert.Equal(1, code);
        Assert.True(File.Exists(_files.ConfigPath));
        Assert.True(File.Exists(Path.Combine(_files.Root, "Reset-NetSteer.ps1")));
        Assert.Contains("Reset-NetSteer.ps1", Output, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Uninstall_with_nothing_installed_succeeds()
    {
        Assert.Equal(0, await RunAsync(null, "uninstall"));
    }

    [Fact]
    public async Task Unknown_command_shows_usage()
    {
        Assert.Equal(2, await RunAsync(null, "frobnicate"));
        Assert.Contains("setup", _err.ToString(), StringComparison.Ordinal);
    }

    private sealed class FakeGroups : ILocalGroups
    {
        public List<string> Calls { get; } = [];

        public void Ensure(string group, string description) => Calls.Add($"ensure {group}");

        public void AddMembers(string group, IReadOnlyList<string> members) => Calls.AddRange(members.Select(m => $"add {group} {m}"));

        public void Delete(string group) => Calls.Add($"delete {group}");
    }

    private sealed class FakeAccess : IFolderAccess
    {
        public List<FolderAccessRule> Applied { get; } = [];

        public void Apply(FolderAccessRule rule) => Applied.Add(rule);

        public void WriteSecret(string path, string text)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            File.WriteAllText(path, text);
        }
    }
}
