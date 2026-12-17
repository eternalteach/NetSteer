using NetSteer.Contracts.Signing;
using NetSteer.Core.Configuration;
using NetSteer.PolicyTool;
using NetSteer.Tests.Support;

namespace NetSteer.Tests.PolicyTool;

public sealed class PolicyToolTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "netsteer-tests", Guid.NewGuid().ToString("N"));
    private readonly SoftwareKeyStore _keys = new();
    private readonly ManualTime _time = new(DateTimeOffset.Parse("2026-12-16T10:00:00Z", System.Globalization.CultureInfo.InvariantCulture));
    private readonly StringWriter _out = new();
    private readonly StringWriter _err = new();

    public PolicyToolTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        _keys.Dispose();
        _out.Dispose();
        _err.Dispose();
        Directory.Delete(_dir, recursive: true);
    }

    private int Run(string input, params string[] args) =>
        new PolicyToolApp(_keys, _time, new StringReader(input), _out, _err, _dir).Run(args);

    private string P(string name) => Path.Combine(_dir, name);

    private void WritePolicy(string file, long version, string group = "team-a", Action<PolicyDocument>? check = null, NetSteerConfig? settings = null, PolicyLocks? locks = null)
    {
        var policy = new PolicyDocument { Group = group, Version = version, Settings = settings ?? EngineFixture.LabConfig(), Locks = locks ?? new PolicyLocks() };
        check?.Invoke(policy);
        File.WriteAllText(P(file), System.Text.Json.JsonSerializer.Serialize(policy, ConfigSerializer.Options));
    }

    private TrustedKeys Trusted(string pub = "admin.pub") => new([TrustedKey.FromSpki(File.ReadAllText(P(pub)).Trim())], []);

    [Fact]
    public void Keygen_writes_the_public_key_the_service_can_load_and_refuses_to_overwrite()
    {
        var made = Run("", "keygen", "--name", "admin");
        var again = Run("", "keygen", "--name", "admin");

        Assert.Equal(PolicyToolApp.Ok, made);
        var key = TrustedKey.FromSpki(File.ReadAllText(P("admin.pub")).Trim());
        Assert.Contains(key.KeyId, _out.ToString(), StringComparison.Ordinal);
        Assert.Equal(PolicyToolApp.Refused, again);
    }

    [Fact]
    public void Signed_policy_passes_verify_and_the_device_check()
    {
        Run("", "keygen", "--name", "admin");
        WritePolicy("policy.json", 1);

        var signed = Run("y\n", "sign", "--key", "admin", "--in", "policy.json", "--out", "policy.signed.json");
        var verified = Run("", "verify", "--in", "policy.signed.json", "--pub", "admin.pub", "--group", "team-a");

        Assert.Equal(PolicyToolApp.Ok, signed);
        Assert.Equal(PolicyToolApp.Ok, verified);
        var envelope = SignedEnvelope.FromJson(File.ReadAllText(P("policy.signed.json")));
        Assert.True(SignatureVerifier.VerifyPolicy(envelope, Trusted(), "team-a", currentVersion: 0).Ok);
    }

    [Fact]
    public void Sign_shows_the_changes_and_signs_only_after_yes()
    {
        Run("", "keygen", "--name", "admin");
        WritePolicy("v1.json", 1);
        Run("", "sign", "--key", "admin", "--in", "v1.json", "--out", "v1.signed.json", "--yes");
        var settings = EngineFixture.LabConfig() with { Rules = [.. EngineFixture.LabConfig().Rules, new Rule { Name = "장비", Type = RuleType.Destination, Targets = ["10.40.0.0/16"], Action = RuleAction.Route, Use = "home" }] };
        WritePolicy("v2.json", 2, settings: settings, locks: new PolicyLocks { AllowPause = true });

        var declined = Run("n\n", "sign", "--key", "admin", "--in", "v2.json", "--previous", "v1.signed.json", "--out", "v2.signed.json");
        var shown = _out.ToString();
        var accepted = Run("y\n", "sign", "--key", "admin", "--in", "v2.json", "--previous", "v1.signed.json", "--out", "v2.signed.json");

        Assert.Equal(PolicyToolApp.Refused, declined);
        Assert.Contains("규칙 추가: 장비", shown, StringComparison.Ordinal);
        Assert.Contains("일시 중지 허용: 아니오 → 예", shown, StringComparison.Ordinal);
        Assert.Equal(PolicyToolApp.Ok, accepted);
        Assert.True(File.Exists(P("v2.signed.json")));
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    public void Sign_refuses_a_version_that_is_not_above_the_previous_signed_copy(long version)
    {
        Run("", "keygen", "--name", "admin");
        WritePolicy("v2.json", 2);
        Run("", "sign", "--key", "admin", "--in", "v2.json", "--out", "v2.signed.json", "--yes");
        WritePolicy("again.json", version);

        var code = Run("y\n", "sign", "--key", "admin", "--in", "again.json", "--previous", "v2.signed.json", "--out", "again.signed.json");

        Assert.Equal(PolicyToolApp.Refused, code);
        Assert.Contains("보다 높아야", _err.ToString(), StringComparison.Ordinal);
        Assert.False(File.Exists(P("again.signed.json")));
    }

    [Fact]
    public void Sign_refuses_invalid_settings_and_a_policy_that_revokes_the_signing_key()
    {
        Run("", "keygen", "--name", "admin");
        var keyId = _keys.Find("admin")!.KeyId;
        WritePolicy("broken.json", 1, settings: EngineFixture.LabConfig() with { Primary = new PrimarySettings { Order = ["nowhere"] }, Rules = [new Rule { Name = "x", Type = RuleType.Destination, Targets = ["10.1.0.0/16"], Action = RuleAction.Route, Use = "nowhere" }] });
        File.WriteAllText(P("revoke.json"), System.Text.Json.JsonSerializer.Serialize(new PolicyDocument { Group = "team-a", Version = 1, Settings = EngineFixture.LabConfig(), RevokedKeyIds = [keyId] }, ConfigSerializer.Options));

        var broken = Run("y\n", "sign", "--key", "admin", "--in", "broken.json", "--out", "broken.signed.json");
        var revoke = Run("y\n", "sign", "--key", "admin", "--in", "revoke.json", "--out", "revoke.signed.json");

        Assert.Equal(PolicyToolApp.Refused, broken);
        Assert.Equal(PolicyToolApp.Refused, revoke);
        Assert.Contains("폐기하는 키", _err.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void Signed_command_expires_in_ten_minutes_by_default_and_cannot_pass_as_a_policy()
    {
        Run("", "keygen", "--name", "admin");

        var code = Run("", "sign-command", "--key", "admin", "--kind", "reapply", "--group", "team-a", "--device", "pc-01", "--out", "cmd.json");

        Assert.Equal(PolicyToolApp.Ok, code);
        var envelope = SignedEnvelope.FromJson(File.ReadAllText(P("cmd.json")));
        var command = SignatureVerifier.VerifyCommand(envelope, Trusted(), "team-a", "pc-01", _time.GetUtcNow(), new HashSet<Guid>());
        Assert.True(command.Ok);
        Assert.Equal(TimeSpan.FromMinutes(10), command.Value!.ExpiresAt - command.Value.IssuedAt);
        Assert.Equal(VerifyFailure.WrongType, SignatureVerifier.VerifyPolicy(envelope, Trusted(), "team-a", 0).Failure);
        _time.Advance(TimeSpan.FromMinutes(11));
        Assert.Equal(PolicyToolApp.Refused, Run("", "verify", "--in", "cmd.json", "--pub", "admin.pub"));
    }

    [Theory]
    [InlineData("0")]
    [InlineData("1441")]
    public void Sign_command_refuses_a_lifetime_outside_one_minute_to_a_day(string minutes)
    {
        Run("", "keygen", "--name", "admin");

        var code = Run("", "sign-command", "--key", "admin", "--kind", "diagnose", "--group", "team-a", "--device", "pc-01", "--minutes", minutes, "--out", "cmd.json");

        Assert.Equal(PolicyToolApp.Refused, code);
        Assert.False(File.Exists(P("cmd.json")));
    }

    [Fact]
    public void Verify_rejects_the_wrong_key_a_changed_payload_and_another_group()
    {
        Run("", "keygen", "--name", "admin");
        Run("", "keygen", "--name", "other");
        WritePolicy("policy.json", 1);
        Run("", "sign", "--key", "admin", "--in", "policy.json", "--out", "policy.signed.json", "--yes");
        var envelope = SignedEnvelope.FromJson(File.ReadAllText(P("policy.signed.json")));
        var tampered = SigningRequests.ReadPayload<PolicyDocument>(envelope, PolicyDocument.TypeName) with { Version = 99 };
        File.WriteAllText(P("tampered.json"), (envelope with { Payload = Convert.ToBase64String(System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(tampered, ConfigSerializer.Options)) }).ToJson());

        Assert.Equal(PolicyToolApp.Refused, Run("", "verify", "--in", "policy.signed.json", "--pub", "other.pub"));
        Assert.Equal(PolicyToolApp.Refused, Run("", "verify", "--in", "tampered.json", "--pub", "admin.pub"));
        Assert.Equal(PolicyToolApp.Refused, Run("", "verify", "--in", "policy.signed.json", "--pub", "admin.pub", "--group", "team-b"));
        Assert.Equal(PolicyToolApp.Ok, Run("", "verify", "--in", "policy.signed.json", "--pub", "admin.pub", "--group", "team-a"));
    }

    [Fact]
    public void Usage_errors_exit_with_two()
    {
        Assert.Equal(PolicyToolApp.Usage, Run("", "sign", "--key"));
        Assert.Equal(PolicyToolApp.Usage, Run("", "explode"));
        Assert.Equal(PolicyToolApp.Usage, Run("", "sign-command", "--key", "admin", "--kind", "format-c", "--group", "g", "--device", "d", "--out", "x"));
    }

    [Fact]
    public void Comparer_names_added_removed_and_changed_items()
    {
        var before = new PolicyDocument { Group = "g", Version = 3, Settings = EngineFixture.LabConfig(), Protected = new ProtectedAdditions { Apps = [@"C:\a.exe"] } };
        var changedRule = EngineFixture.LabConfig().Rules[0] with { Targets = ["10.31.0.0/16"] };
        var after = before with
        {
            Version = 4,
            Settings = EngineFixture.LabConfig() with { Rules = [changedRule], Networks = [EngineFixture.LabConfig().Networks[0]], Primary = new PrimarySettings { Order = ["home"] } },
            Protected = new ProtectedAdditions { Apps = [@"C:\b.exe"] },
        };

        var lines = PolicyComparer.Describe(before, after);

        Assert.Contains("버전: 3 → 4", lines);
        Assert.Contains("규칙 변경: 실험실", lines);
        Assert.Contains("네트워크 삭제: wifi", lines);
        Assert.Contains("대표망 순서: wifi, home → home", lines);
        Assert.Contains(@"보호 앱 추가: C:\b.exe", lines);
        Assert.Contains(@"보호 앱 삭제: C:\a.exe", lines);
    }
}
