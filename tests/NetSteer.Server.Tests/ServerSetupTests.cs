using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.Extensions.Configuration;
using NetSteer.Server.Hosting;

namespace NetSteer.Server.Tests;

/// <summary>서버 MSI가 부르는 NetSteer.Server.exe setup. 프로그램 폴더의 appsettings.Production.json을 쓴다.</summary>
public sealed class ServerSetupTests : IDisposable
{
    private const string Password = "pfx-SECRET-pass";

    private readonly string _dir = Path.Combine(Path.GetTempPath(), "netsteer-server-tests", Guid.NewGuid().ToString("N"));
    private readonly string _program;
    private readonly string _defaultData;
    private readonly string _source;
    private readonly StringWriter _out = new();
    private readonly StringWriter _err = new();
    private readonly FakeAccess _access = new();
    private readonly FakeFirewall _firewall = new();

    public ServerSetupTests()
    {
        _program = Path.Combine(_dir, "program");
        _defaultData = Path.Combine(_dir, "ProgramData", "NetSteer", "Server");
        _source = Path.Combine(_dir, "source");
        Directory.CreateDirectory(_program);
        Directory.CreateDirectory(_source);
    }

    public void Dispose()
    {
        _out.Dispose();
        _err.Dispose();
        Directory.Delete(_dir, recursive: true);
    }

    private string SettingsPath => Path.Combine(_program, ServerSetup.FileName);

    private string Json(params (string Name, string Value)[] properties)
    {
        var all = new Dictionary<string, string> { ["ORIGINAL_DATABASE"] = Path.Combine(_source, "NetSteer.Server.msi") };
        foreach (var (name, value) in properties)
        {
            all[name] = value;
        }

        return JsonSerializer.Serialize(all);
    }

    private ServerSetupReport Apply(params (string Name, string Value)[] properties) =>
        ServerSetup.Apply(ServerSetupValues.FromJson(Json(properties)), _program, _defaultData, _access);

    private ServerOptions Load()
    {
        var configuration = new ConfigurationBuilder().AddJsonFile(SettingsPath).Build();
        return configuration.GetSection(ServerOptions.Section).Get<ServerOptions>()!;
    }

    private string MakePfx(string password)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var certificate = new CertificateRequest("CN=netsteer.corp.example", key, HashAlgorithmName.SHA256)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));
        var path = Path.Combine(_source, "server.pfx");
        File.WriteAllBytes(path, certificate.Export(X509ContentType.Pkcs12, password));
        return path;
    }

    [Fact]
    public void First_install_writes_names_ranges_and_the_default_data_folder()
    {
        var report = Apply(("SERVER_NAMES", "netsteer.corp.example; netsteer"), ("ADMIN_RANGES", "10.1.0.0/24,10.2.0.0/24"));

        Assert.True(report.Ok, string.Join(" / ", report.Problems));
        var options = Load();
        Assert.Equal(_defaultData, options.DataDirectory);
        Assert.Equal(["netsteer.corp.example", "netsteer"], options.ServerNames);
        Assert.Equal(["10.1.0.0/24", "10.2.0.0/24"], options.AdminSite.AllowedRanges);
        Assert.Contains(_access.Folders, f => f == _defaultData);
        Assert.Contains(_access.Secrets, f => f == SettingsPath);
    }

    [Fact]
    public void Upgrade_without_values_changes_nothing()
    {
        Assert.True(Apply(("SERVER_NAMES", "netsteer.corp.example"), ("DATA_DIR", Path.Combine(_dir, "D"))).Ok);
        var before = File.ReadAllBytes(SettingsPath);

        Assert.True(Apply().Ok);

        Assert.Equal(before, File.ReadAllBytes(SettingsPath));
        Assert.Equal(Path.Combine(_dir, "D"), Load().DataDirectory);
    }

    [Fact]
    public void Upgrade_changes_only_the_given_values()
    {
        Assert.True(Apply(("SERVER_NAMES", "netsteer.corp.example"), ("ADMIN_RANGES", "10.1.0.0/24")).Ok);

        Assert.True(Apply(("ADMIN_RANGES", "10.9.0.0/16")).Ok);

        Assert.Equal(["netsteer.corp.example"], Load().ServerNames);
        Assert.Equal(["10.9.0.0/16"], Load().AdminSite.AllowedRanges);
    }

    [Theory]
    [InlineData("ADMIN_RANGES", "10.1.0.0/33")]
    [InlineData("ADMIN_RANGES", "intranet")]
    [InlineData("DATA_DIR", "data")]
    [InlineData("SERVER_NAMES", "bad name")]
    public void Bad_values_write_nothing(string name, string value)
    {
        var report = Apply((name, value));

        Assert.False(report.Ok);
        Assert.False(File.Exists(SettingsPath));
    }

    [Fact]
    public void Company_certificate_is_copied_and_its_password_is_kept_only_in_the_settings_file()
    {
        var pfx = MakePfx(Password);

        var report = Apply(("CERT_FILE", pfx), ("CERT_PASSWORD", Password));

        Assert.True(report.Ok, string.Join(" / ", report.Problems));
        var options = Load();
        Assert.Equal(Path.Combine(_defaultData, "server.pfx"), options.Certificate);
        Assert.Equal(Password, options.CertificatePassword);
        Assert.True(File.Exists(options.Certificate));
    }

    [Fact]
    public void Wrong_certificate_password_is_refused_without_showing_it()
    {
        var pfx = MakePfx(Password);

        var report = Apply(("CERT_FILE", pfx), ("CERT_PASSWORD", "wrong-SECRET"));

        Assert.False(report.Ok);
        Assert.DoesNotContain(report.Problems, p => p.Contains("wrong-SECRET", StringComparison.Ordinal));
    }

    [Fact]
    public void Values_do_not_show_the_password_when_printed()
    {
        Assert.DoesNotContain(Password, ServerSetupValues.FromJson(Json(("CERT_PASSWORD", Password))).ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Command_reads_standard_input()
    {
        var code = await ServerSetupCommand.RunAsync(["setup"], new StringReader(Json(("SERVER_NAMES", "netsteer"))), _out, _err, _program, _defaultData, _access, _firewall);

        Assert.Equal(0, code);
        Assert.Equal(["netsteer"], Load().ServerNames);
    }

    [Fact]
    public async Task Command_refuses_values_on_the_command_line_without_echoing_them()
    {
        var code = await ServerSetupCommand.RunAsync(["setup", "CERT_PASSWORD=" + Password], new StringReader(""), _out, _err, _program, _defaultData, _access, _firewall);

        Assert.Equal(2, code);
        Assert.DoesNotContain(Password, _out.ToString() + _err.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Command_with_an_unknown_property_fails_without_its_value()
    {
        var code = await ServerSetupCommand.RunAsync(["setup"], new StringReader($$"""{ "CERT_PASSWRD": "{{Password}}" }"""), _out, _err, _program, _defaultData, _access, _firewall);

        Assert.Equal(1, code);
        Assert.Contains("CERT_PASSWRD", _err.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(Password, _out.ToString() + _err.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void Firewall_opens_the_pc_port_to_all_and_the_admin_port_to_the_admin_ranges()
    {
        var report = Apply(("ADMIN_RANGES", "10.1.0.0/24;10.2.0.0/24"));

        Assert.Collection(report.Firewall,
            r =>
            {
                Assert.Equal((ServerSetup.AgentRuleName, 8443), (r.Name, r.Port));
                Assert.Empty(r.RemoteAddresses);
            },
            r =>
            {
                Assert.Equal((ServerSetup.AdminRuleName, 9443), (r.Name, r.Port));
                Assert.Equal(["10.1.0.0/24", "10.2.0.0/24"], r.RemoteAddresses);
            });
    }

    [Fact]
    public void Firewall_has_no_admin_rule_when_the_admin_site_is_local_only()
    {
        var report = Apply();

        var rule = Assert.Single(report.Firewall);
        Assert.Equal(ServerSetup.AgentRuleName, rule.Name);
        Assert.Empty(rule.RemoteAddresses);
    }

    [Fact]
    public void Firewall_follows_ports_already_in_the_settings_file()
    {
        File.WriteAllText(SettingsPath, """{ "NetSteer": { "AgentApi": { "Port": 18443 }, "AdminSite": { "Port": 19443, "AllowedRanges": [ "10.5.0.0/16" ] } } }""");

        var report = Apply();

        Assert.Equal([(ServerSetup.AgentRuleName, 18443), (ServerSetup.AdminRuleName, 19443)], report.Firewall.Select(r => (r.Name, r.Port)));
        Assert.Equal(["10.5.0.0/16"], report.Firewall[1].RemoteAddresses);
    }

    [Fact]
    public async Task Command_sets_the_firewall_after_saving()
    {
        var code = await ServerSetupCommand.RunAsync(["setup"], new StringReader(Json(("ADMIN_RANGES", "10.1.0.0/24"))), _out, _err, _program, _defaultData, _access, _firewall);

        Assert.Equal(0, code);
        Assert.Equal([ServerSetup.AgentRuleName, ServerSetup.AdminRuleName], _firewall.Rules!.Select(r => r.Name));
    }

    [Fact]
    public async Task Command_leaves_the_firewall_alone_when_values_are_wrong()
    {
        var code = await ServerSetupCommand.RunAsync(["setup"], new StringReader(Json(("ADMIN_RANGES", "not-a-range"))), _out, _err, _program, _defaultData, _access, _firewall);

        Assert.Equal(1, code);
        Assert.Null(_firewall.Rules);
        Assert.False(_firewall.Removed);
    }

    [Fact]
    public async Task Uninstall_removes_the_firewall_rules_and_keeps_the_settings()
    {
        Assert.True(Apply(("SERVER_NAMES", "netsteer")).Ok);

        var code = await ServerSetupCommand.RunAsync(["uninstall"], new StringReader(""), _out, _err, _program, _defaultData, _access, _firewall);

        Assert.Equal(0, code);
        Assert.True(_firewall.Removed);
        Assert.True(File.Exists(SettingsPath));
    }

    [Fact]
    public async Task Uninstall_takes_no_arguments()
    {
        var code = await ServerSetupCommand.RunAsync(["uninstall", "now"], new StringReader(""), _out, _err, _program, _defaultData, _access, _firewall);

        Assert.Equal(2, code);
        Assert.False(_firewall.Removed);
    }

    private sealed class FakeFirewall : IServerFirewall
    {
        public IReadOnlyList<FirewallRule>? Rules { get; private set; }

        public bool Removed { get; private set; }

        public void Replace(IReadOnlyList<FirewallRule> rules) => Rules = rules;

        public void RemoveAll() => Removed = true;
    }

    private sealed class FakeAccess : IServerFileAccess
    {
        public List<string> Folders { get; } = [];

        public List<string> Secrets { get; } = [];

        public void ProtectFolder(string path)
        {
            Directory.CreateDirectory(path);
            Folders.Add(path);
        }

        public void WriteSecret(string path, string text)
        {
            File.WriteAllText(path, text);
            Secrets.Add(path);
        }
    }
}
