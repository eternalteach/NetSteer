using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using NetSteer.Core.Configuration;
using NetSteer.Service;
using NetSteer.Service.Agent;
using NetSteer.Service.Setup;

namespace NetSteer.Tests.Service.Setup;

/// <summary>설치 값 검사와 ProgramData 파일 쓰기. MSI가 표준 입력으로 넘기는 값을 그대로 쓴다.</summary>
public sealed class InstallSetupTests : IDisposable
{
    private const string Token = "tok-SECRET-0123456789";
    private const string Pin = "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99";

    private readonly string _dir = Path.Combine(Path.GetTempPath(), "netsteer-tests", Guid.NewGuid().ToString("N"));
    private readonly string _source;
    private readonly ServiceFiles _files;

    public InstallSetupTests()
    {
        _source = Path.Combine(_dir, "source");
        Directory.CreateDirectory(_source);
        _files = new ServiceFiles(Path.Combine(_dir, "data"));
        File.WriteAllText(Path.Combine(_source, "team-a.pub"), NewKey(256));
        File.WriteAllText(Path.Combine(_source, "team-a-backup.pub"), NewKey(256));
    }

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private InstallSetup Setup() => new(_files);

    private InstallValues Values(params (string Name, string Value)[] properties)
    {
        var all = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var (name, value) in properties)
        {
            all[name] = value; // 뒤에 준 값이 앞의 값을 바꾼다.
        }

        all["ORIGINAL_DATABASE"] = Path.Combine(_source, "NetSteer.msi");
        return InstallValues.FromJson(JsonSerializer.Serialize(all));
    }

    private static string NewKey(int bits)
    {
        using var key = ECDsa.Create(bits == 256 ? ECCurve.NamedCurves.nistP256 : ECCurve.NamedCurves.nistP384);
        return Convert.ToBase64String(key.ExportSubjectPublicKeyInfo());
    }

    private InstallValues Managed(params (string Name, string Value)[] more) => Values(
        [("MODE", "managed"), ("GROUP", "team-a"), ("SERVER_URL", "https://netsteer.corp.example:8443"), ("SERVER_PIN", Pin),
            ("ENROLL_TOKEN", Token), ("POLICY_KEYS", "team-a.pub;team-a-backup.pub"), .. more]);

    private string[] AllFiles() =>
        Directory.Exists(_files.Root) ? Directory.GetFiles(_files.Root, "*", SearchOption.AllDirectories) : [];

    [Fact]
    public void Standalone_install_with_no_values_succeeds_and_writes_no_management()
    {
        var report = Setup().Apply(Values());

        Assert.True(report.Ok, string.Join(" / ", report.Problems));
        Assert.True(_files.LoadConfig().Management is null or { Mode: ManagementMode.Standalone });
    }

    [Fact]
    public void Managed_install_writes_files_the_service_already_reads()
    {
        File.WriteAllText(Path.Combine(_source, "protected.json"), """{ "apps": [ "C:\\EDR\\agent.exe" ], "domains": [ "edr.example" ] }""");

        var report = Setup().Apply(Managed(("PROTECTED_FILE", "protected.json"), ("POLICY_URL", @"\\files\netsteer\team-a.policy.json")));

        Assert.True(report.Ok, string.Join(" / ", report.Problems));
        var m = _files.LoadConfig().Management!;
        Assert.Equal(ManagementMode.Managed, m.Mode);
        Assert.Equal("team-a", m.Group);
        Assert.Equal("https://netsteer.corp.example:8443", m.ServerUrl);
        Assert.Equal(@"\\files\netsteer\team-a.policy.json", m.PolicyUrl);
        using (AgentSetup.Connect(m, out var problem))
        {
            Assert.Null(problem);
        }

        Assert.Equal(2, _files.LoadKeys().Count);
        Assert.Contains(@"C:\EDR\agent.exe", _files.LoadProtected().Apps);
        Assert.Contains("windowsupdate.com", _files.LoadProtected().Domains);
        Assert.Equal(Token, new AgentFiles(_files.Root).ReadToken());
    }

    [Fact]
    public void Server_pin_is_accepted_by_the_agent_connection()
    {
        Assert.True(Setup().Apply(Managed()).Ok);

        using var connection = AgentSetup.Connect(_files.LoadConfig().Management, out var problem);

        Assert.Null(problem);
        Assert.NotNull(connection);
    }

    [Fact]
    public void Company_ca_file_is_copied_into_the_data_folder()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var ca = new CertificateRequest("CN=Corp Root", key, HashAlgorithmName.SHA256)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));
        File.WriteAllText(Path.Combine(_source, "corp-root.pem"), ca.ExportCertificatePem());

        var values = Values(("MODE", "managed"), ("GROUP", "team-a"), ("SERVER_URL", "https://netsteer.corp.example:8443"),
            ("SERVER_CA", "corp-root.pem"), ("POLICY_KEYS", "team-a.pub"));
        var report = Setup().Apply(values);

        Assert.True(report.Ok, string.Join(" / ", report.Problems));
        var m = _files.LoadConfig().Management!;
        Assert.Equal(Path.Combine(_files.Root, "server-ca.pem"), m.ServerCaFile);
        Assert.Null(m.ServerPin);
        using var connection = AgentSetup.Connect(m, out var problem);
        Assert.Null(problem);
    }

    [Fact]
    public void Pem_armored_public_key_is_accepted()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        File.WriteAllText(Path.Combine(_source, "pem.pub"), key.ExportSubjectPublicKeyInfoPem());

        var report = Setup().Apply(Managed(("POLICY_KEYS", "pem.pub")));

        Assert.True(report.Ok, string.Join(" / ", report.Problems));
        Assert.Single(_files.LoadKeys());
    }

    public static TheoryData<string, string[]> Refused => new()
    {
        { "그룹 없음", ["GROUP", ""] },
        { "http 서버", ["SERVER_URL", "http://netsteer.corp.example"] },
        { "지문 모양", ["SERVER_PIN", "1234"] },
        { "키 파일 없음", ["POLICY_KEYS", "missing.pub"] },
        { "P-384 키", ["POLICY_KEYS", "p384.pub"] },
        { "모드 이름", ["MODE", "cloud"] },
        { "운영자 이름", ["OPERATORS", "CORP\\ops;;"] },
    };

    [Theory]
    [MemberData(nameof(Refused))]
    public void Bad_values_are_refused_without_writing_anything_or_showing_the_token(string why, string[] change)
    {
        File.WriteAllText(Path.Combine(_source, "p384.pub"), NewKey(384));
        var all = new Dictionary<string, string>
        {
            ["MODE"] = "managed",
            ["GROUP"] = "team-a",
            ["SERVER_URL"] = "https://netsteer.corp.example:8443",
            ["SERVER_PIN"] = Pin,
            ["ENROLL_TOKEN"] = Token,
            ["POLICY_KEYS"] = "team-a.pub",
            ["ORIGINAL_DATABASE"] = Path.Combine(_source, "NetSteer.msi"),
            [change[0]] = change[1],
        };

        var report = Setup().Apply(InstallValues.FromJson(JsonSerializer.Serialize(all)));

        Assert.False(report.Ok, why);
        Assert.Empty(AllFiles());
        Assert.DoesNotContain(report.Problems.Concat(report.Notes), m => m.Contains(Token, StringComparison.Ordinal));
    }

    [Fact]
    public void Pin_and_company_ca_together_are_refused()
    {
        File.WriteAllText(Path.Combine(_source, "corp-root.pem"), "x");

        Assert.False(Setup().Apply(Managed(("SERVER_CA", "corp-root.pem"))).Ok);
    }

    [Fact]
    public void Server_without_a_way_to_check_it_is_refused()
    {
        Assert.False(Setup().Apply(Managed(("SERVER_PIN", ""))).Ok);
    }

    [Fact]
    public void Managed_mode_needs_a_policy_key()
    {
        Assert.False(Setup().Apply(Managed(("POLICY_KEYS", ""))).Ok);
    }

    [Fact]
    public void Managed_mode_needs_a_server_or_a_policy_file()
    {
        Assert.False(Setup().Apply(Values(("MODE", "managed"), ("GROUP", "team-a"), ("POLICY_KEYS", "team-a.pub"))).Ok);
    }

    [Fact]
    public void Token_without_a_server_is_refused()
    {
        var report = Setup().Apply(Values(("MODE", "managed"), ("GROUP", "team-a"), ("POLICY_URL", @"\\files\p.json"),
            ("POLICY_KEYS", "team-a.pub"), ("ENROLL_TOKEN", Token)));

        Assert.False(report.Ok);
        Assert.DoesNotContain(report.Problems, m => m.Contains(Token, StringComparison.Ordinal));
    }

    [Fact]
    public void Managed_values_in_standalone_mode_are_refused()
    {
        Assert.False(Setup().Apply(Values(("MODE", "standalone"), ("GROUP", "team-a"))).Ok);
    }

    [Fact]
    public void Unknown_property_is_refused_without_its_value()
    {
        var ex = Assert.Throws<FormatException>(() => InstallValues.FromJson("""{ "ENROLL_TOKNE": "tok-SECRET-0123456789" }"""));

        Assert.Contains("ENROLL_TOKNE", ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(Token, ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Values_do_not_show_the_token_when_printed()
    {
        Assert.DoesNotContain(Token, Managed().ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void Upgrade_without_values_keeps_everything_byte_for_byte()
    {
        Assert.True(Setup().Apply(Managed()).Ok);
        var before = AllFiles().ToDictionary(f => f, File.ReadAllBytes);

        var report = Setup().Apply(Values());

        Assert.True(report.Ok, string.Join(" / ", report.Problems));
        Assert.Equal(before.Keys.Order(), AllFiles().Order());
        Assert.All(before, kv => Assert.Equal(kv.Value, File.ReadAllBytes(kv.Key)));
    }

    [Fact]
    public void Upgrade_changes_only_the_given_values_and_keeps_rules()
    {
        Assert.True(Setup().Apply(Managed()).Ok);
        var config = _files.LoadConfig() with { Networks = [new NetworkProfile { Id = "home", Name = "집", Kind = NetworkKind.Wired }] };
        File.WriteAllText(_files.ConfigPath, ConfigSerializer.Serialize(config));

        var report = Setup().Apply(Values(("SERVER_URL", "https://new.corp.example:8443")));

        Assert.True(report.Ok, string.Join(" / ", report.Problems));
        var after = _files.LoadConfig();
        Assert.Equal("home", Assert.Single(after.Networks).Id);
        Assert.Equal("team-a", after.Management!.Group);
        Assert.Equal("https://new.corp.example:8443", after.Management.ServerUrl);
        Assert.Equal(2, _files.LoadKeys().Count);
    }

    [Fact]
    public void Protected_list_only_grows()
    {
        File.WriteAllText(Path.Combine(_source, "a.json"), """{ "apps": [ "C:\\A\\a.exe" ] }""");
        File.WriteAllText(Path.Combine(_source, "b.json"), """{ "apps": [ "C:\\B\\b.exe" ] }""");
        Assert.True(Setup().Apply(Values(("PROTECTED_FILE", "a.json"))).Ok);

        Assert.True(Setup().Apply(Values(("PROTECTED_FILE", "b.json"))).Ok);

        Assert.Contains(@"C:\A\a.exe", _files.LoadProtected().Apps);
        Assert.Contains(@"C:\B\b.exe", _files.LoadProtected().Apps);
    }

    [Fact]
    public void One_policy_key_gets_a_note_recommending_a_spare()
    {
        var report = Setup().Apply(Managed(("POLICY_KEYS", "team-a.pub")));

        Assert.True(report.Ok);
        Assert.Contains(report.Notes, n => n.Contains("2개", StringComparison.Ordinal));
    }

    [Fact]
    public void Driver_request_gets_a_note_that_it_is_not_included_yet()
    {
        var report = Setup().Apply(Values(("INSTALL_DRIVER", "1")));

        Assert.True(report.Ok);
        Assert.Contains(report.Notes, n => n.Contains("드라이버", StringComparison.Ordinal));
    }

    [Fact]
    public void Operators_are_split_and_trimmed()
    {
        var values = Values(("OPERATORS", @"CORP\netsteer-ops; CORP\kim "));

        Assert.Equal([@"CORP\netsteer-ops", @"CORP\kim"], values.Operators);
    }

    [Fact]
    public void Data_folder_access_keeps_secrets_from_ordinary_users()
    {
        var plan = DataFolderAccess.Plan(_files.Root);

        var root = Assert.Single(plan, r => r.Path == _files.Root);
        Assert.True(root.IsDirectory);
        Assert.Equal(
            [new AccessGrant(AccessPrincipal.System, AccessLevel.Full), new AccessGrant(AccessPrincipal.Administrators, AccessLevel.Full), new AccessGrant(AccessPrincipal.Users, AccessLevel.Read)],
            root.Grants);
        foreach (var secret in new[] { Path.Combine(_files.Root, "agent"), Path.Combine(_files.Root, "journal"), Path.Combine(_files.Root, "enrollment-token.txt") })
        {
            var rule = Assert.Single(plan, r => r.Path == secret);
            Assert.DoesNotContain(rule.Grants, g => g.Principal == AccessPrincipal.Users);
        }
    }
}
