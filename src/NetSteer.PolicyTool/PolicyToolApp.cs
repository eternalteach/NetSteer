using System.Security.Cryptography;
using System.Text.Json;
using NetSteer.Contracts.Signing;
using NetSteer.Platform;

namespace NetSteer.PolicyTool;

/// <summary>
/// netsteer-policy: 관리자 PC에서 정책과 원격 명령에 TPM 키로 서명한다.
/// 끝 코드: 0 성공, 1 거부(확인 실패, 사용자가 서명하지 않음), 2 사용법 오류.
/// </summary>
internal sealed class PolicyToolApp(ISigningKeyStore keys, TimeProvider time, TextReader input, TextWriter output, TextWriter error, string currentDirectory)
{
    public const int Ok = 0;
    public const int Refused = 1;
    public const int Usage = 2;

    private const string Help = """
        netsteer-policy keygen  --name <키 이름> [--out <폴더>]
            TPM 안에 서명 키를 만들고 공개 키 파일(<키 이름>.pub)과 keyId를 내보냅니다.
        netsteer-policy sign    --key <키 이름> --in <정책 본문.json> --out <서명본> [--previous <이전 서명본>] [--yes]
            이전 서명본과의 차이를 보여주고 y를 받으면 서명합니다. 버전은 이전 서명본보다 높아야 합니다.
        netsteer-policy sign-command --key <키 이름> --kind reapply|diagnose|reset --group <그룹> --device <기기 id>... --out <파일> [--minutes 10]
            원격 명령에 서명합니다. 유효 시간은 기본 10분, 최대 1440분입니다.
        netsteer-policy verify  --in <서명본> --pub <키.pub>... [--group <그룹>]
            서명과 그룹을 확인하고 내용을 요약합니다.
        """;

    public int Run(string[] args)
    {
        ArgumentNullException.ThrowIfNull(args);
        if (args.Length == 0 || args[0] is "-h" or "--help" or "help")
        {
            output.WriteLine(Help);
            return args.Length == 0 ? Usage : Ok;
        }

        Arguments parsed;
        try
        {
            parsed = Arguments.Parse(args.AsSpan(1));
        }
        catch (ArgumentException ex)
        {
            return Fail(Usage, ex.Message);
        }

        try
        {
            return args[0] switch
            {
                "keygen" => KeyGen(parsed),
                "sign" => Sign(parsed),
                "sign-command" => SignCommand(parsed),
                "verify" => Verify(parsed),
                _ => Fail(Usage, $"모르는 명령: {args[0]}\n{Help}"),
            };
        }
        catch (UsageException ex)
        {
            return Fail(Usage, ex.Message);
        }
        catch (Exception ex) when (ex is CryptographicException or InvalidOperationException or IOException or UnauthorizedAccessException or JsonException or FormatException or ArgumentException)
        {
            return Fail(Refused, ex.Message);
        }
    }

    private int KeyGen(Arguments a)
    {
        var name = a.Required("name");
        var folder = Path.GetFullPath(a.Optional("out") ?? ".", currentDirectory);
        var pubPath = Path.Combine(folder, name + ".pub");
        if (File.Exists(pubPath))
        {
            return Fail(Refused, $"{pubPath}이 이미 있습니다. 다른 이름을 쓰거나 파일을 옮기세요.");
        }

        var info = keys.Create(name);
        Directory.CreateDirectory(folder);
        File.WriteAllText(pubPath, info.PublicKeySpki + Environment.NewLine);
        output.WriteLine($"키 '{name}'을 TPM 안에 만들었습니다.");
        output.WriteLine($"keyId: {info.KeyId}");
        output.WriteLine($"공개 키: {pubPath}");
        output.WriteLine("이 공개 키를 PC의 C:\\ProgramData\\NetSteer\\keys\\ 에 넣어야 이 키로 서명한 정책을 받아들입니다.");
        return Ok;
    }

    private int Sign(Arguments a)
    {
        var keyName = a.Required("key");
        var next = SigningRequests.ReadPolicy(File.ReadAllText(PathOf(a.Required("in"))));
        var outPath = PathOf(a.Required("out"));
        var previous = a.Optional("previous") is { } p
            ? SigningRequests.ReadPayload<PolicyDocument>(SignedEnvelope.FromJson(File.ReadAllText(PathOf(p))), PolicyDocument.TypeName)
            : null;
        var info = keys.Find(keyName) ?? throw new InvalidOperationException($"키 '{keyName}'이 이 PC의 TPM에 없습니다. keygen으로 먼저 만드세요.");

        var errors = SigningRequests.CheckPolicy(next, previous, info.KeyId);
        if (errors.Count > 0)
        {
            error.WriteLine("서명하지 않았습니다:");
            foreach (var e in errors)
            {
                error.WriteLine("  - " + e);
            }

            return Refused;
        }

        output.WriteLine(previous is null ? "이전 서명본 없이 서명합니다(--previous를 주면 차이를 보여줍니다)." : "이전 서명본과의 차이:");
        foreach (var line in PolicyComparer.Describe(previous, next))
        {
            output.WriteLine("  " + line);
        }

        output.WriteLine($"키: {keyName} ({info.KeyId})");
        if (!a.Flag("yes") && !Confirm("이 정책에 서명할까요? (y/N) "))
        {
            return Fail(Refused, "서명하지 않았습니다.");
        }

        using var key = keys.Open(keyName);
        var envelope = EnvelopeSigner.Sign(next, key);
        SelfCheck(envelope, info);
        File.WriteAllText(outPath, envelope.ToJson());
        output.WriteLine($"서명본을 {outPath}에 썼습니다. 그룹 {next.Group}, 버전 {next.Version}.");
        return Ok;
    }

    private int SignCommand(Arguments a)
    {
        var keyName = a.Required("key");
        var kind = a.Required("kind") switch
        {
            "reapply" => CommandKind.Reapply,
            "diagnose" => CommandKind.Diagnose,
            "reset" => CommandKind.ResetToDefaults,
            var other => throw new UsageException($"--kind는 reapply, diagnose, reset 중 하나입니다: {other}"),
        };
        var minutes = a.Optional("minutes") is { } m
            ? int.TryParse(m, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var v) ? v : throw new UsageException("--minutes는 숫자여야 합니다.")
            : (int)RemoteCommand.DefaultLifetime.TotalMinutes;
        var outPath = PathOf(a.Required("out"));
        var info = keys.Find(keyName) ?? throw new InvalidOperationException($"키 '{keyName}'이 이 PC의 TPM에 없습니다. keygen으로 먼저 만드세요.");
        var command = SigningRequests.CreateCommand(kind, a.Required("group"), a.Many("device"), time.GetUtcNow(), TimeSpan.FromMinutes(minutes));

        using var key = keys.Open(keyName);
        var envelope = EnvelopeSigner.Sign(command, key);
        SelfCheck(envelope, info);
        File.WriteAllText(outPath, envelope.ToJson());
        output.WriteLine(SigningRequests.Describe(command));
        output.WriteLine($"명령 id {command.Id}를 {outPath}에 썼습니다.");
        return Ok;
    }

    private int Verify(Arguments a)
    {
        var envelope = SignedEnvelope.FromJson(File.ReadAllText(PathOf(a.Required("in"))));
        var pubs = a.Many("pub");
        if (pubs.Count == 0)
        {
            throw new UsageException("--pub로 공개 키 파일을 하나 이상 주세요.");
        }

        var trusted = new TrustedKeys([.. pubs.Select(f => TrustedKey.FromSpki(File.ReadAllText(PathOf(f)).Trim()))], []);
        using var payload = JsonDocument.Parse(Convert.FromBase64String(envelope.Payload));
        var type = payload.RootElement.TryGetProperty("type", out var t) ? t.GetString() : null;
        if (type == PolicyDocument.TypeName)
        {
            var claimed = SigningRequests.ReadPayload<PolicyDocument>(envelope, PolicyDocument.TypeName);
            var result = SignatureVerifier.VerifyPolicy(envelope, trusted, a.Optional("group") ?? claimed.Group, currentVersion: 0);
            if (!result.Ok)
            {
                return Fail(Refused, $"확인 실패: {Explain(result.Failure)}");
            }

            output.WriteLine($"확인됨: 정책, 그룹 {result.Value!.Group}, 버전 {result.Value.Version}, 키 {envelope.KeyId}");
            output.WriteLine($"  네트워크 {result.Value.Settings.Networks.Count}개, 규칙 {result.Value.Settings.Rules.Count}개");
            return Ok;
        }

        if (type == RemoteCommand.TypeName)
        {
            var claimed = SigningRequests.ReadPayload<RemoteCommand>(envelope, RemoteCommand.TypeName);
            var group = a.Optional("group") ?? claimed.Group;
            var device = claimed.DeviceIds.Count > 0 ? claimed.DeviceIds[0] : "";
            var result = SignatureVerifier.VerifyCommand(envelope, trusted, group, device, time.GetUtcNow(), new HashSet<Guid>());
            if (!result.Ok)
            {
                return Fail(Refused, $"확인 실패: {Explain(result.Failure)}");
            }

            output.WriteLine($"확인됨: {SigningRequests.Describe(result.Value!)}");
            return Ok;
        }

        return Fail(Refused, $"확인 실패: 모르는 문서 종류 {type ?? "(없음)"}");
    }

    /// <summary>방금 만든 서명이 PC 쪽 확인을 통과하는지 바로 본다.</summary>
    private static void SelfCheck(SignedEnvelope envelope, SigningKeyInfo info)
    {
        if (!string.Equals(envelope.KeyId, info.KeyId, StringComparison.Ordinal))
        {
            throw new CryptographicException("서명한 키가 찾은 키와 다릅니다.");
        }

        using var check = ECDsa.Create();
        check.ImportSubjectPublicKeyInfo(Convert.FromBase64String(info.PublicKeySpki), out _);
        if (!check.VerifyData(Convert.FromBase64String(envelope.Payload), Convert.FromBase64String(envelope.Signature), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation))
        {
            throw new CryptographicException("방금 만든 서명이 공개 키로 확인되지 않습니다.");
        }
    }

    private bool Confirm(string question)
    {
        output.Write(question);
        var answer = input.ReadLine();
        return answer is not null && answer.Trim() is "y" or "Y" or "yes";
    }

    private string PathOf(string path) => Path.GetFullPath(path, currentDirectory);

    private int Fail(int code, string message)
    {
        error.WriteLine(message);
        return code;
    }

    private static string Explain(VerifyFailure failure) => failure switch
    {
        VerifyFailure.Malformed => "파일 형식이 잘못됐습니다.",
        VerifyFailure.UnsupportedAlg => "지원하지 않는 서명 방식입니다.",
        VerifyFailure.UnknownKey => "주어진 공개 키 중 서명한 키가 없습니다.",
        VerifyFailure.RevokedKey => "폐기된 키로 서명했습니다.",
        VerifyFailure.BadSignature => "서명이 내용과 맞지 않습니다(내용이 바뀌었을 수 있음).",
        VerifyFailure.WrongType => "문서 종류가 다릅니다.",
        VerifyFailure.WrongGroup => "그룹이 다릅니다.",
        VerifyFailure.NotNewer => "버전이 더 높지 않습니다.",
        VerifyFailure.NotYetValid => "아직 유효하지 않습니다(발급 시각이 미래).",
        VerifyFailure.Expired => "유효 시간이 지났습니다.",
        VerifyFailure.LifetimeTooLong => "유효 시간이 24시간을 넘습니다.",
        VerifyFailure.NotTargeted => "대상 기기가 아닙니다.",
        VerifyFailure.Replayed => "이미 실행한 명령입니다.",
        _ => failure.ToString(),
    };

    private sealed class UsageException(string message) : Exception(message);

    /// <summary>--이름 값, 반복 가능한 --device/--pub, 값 없는 --yes.</summary>
    private sealed class Arguments
    {
        private static readonly HashSet<string> Flags = new(StringComparer.Ordinal) { "yes" };
        private readonly Dictionary<string, List<string>> _values = new(StringComparer.Ordinal);

        public static Arguments Parse(ReadOnlySpan<string> args)
        {
            var parsed = new Arguments();
            for (var i = 0; i < args.Length; i++)
            {
                if (!args[i].StartsWith("--", StringComparison.Ordinal) || args[i].Length < 3)
                {
                    throw new ArgumentException($"알 수 없는 인자: {args[i]}");
                }

                var name = args[i][2..];
                if (Flags.Contains(name))
                {
                    parsed.Add(name, "true");
                    continue;
                }

                if (i + 1 >= args.Length || args[i + 1].StartsWith("--", StringComparison.Ordinal))
                {
                    throw new ArgumentException($"--{name} 다음에 값이 있어야 합니다.");
                }

                parsed.Add(name, args[++i]);
            }

            return parsed;
        }

        public string Required(string name) =>
            Optional(name) ?? throw new UsageException($"--{name}이 필요합니다.");

        public string? Optional(string name) =>
            _values.TryGetValue(name, out var v) ? v.Count == 1 ? v[0] : throw new UsageException($"--{name}은 한 번만 줄 수 있습니다.") : null;

        public List<string> Many(string name) => _values.TryGetValue(name, out var v) ? v : [];

        public bool Flag(string name) => _values.ContainsKey(name);

        private void Add(string name, string value)
        {
            if (!_values.TryGetValue(name, out var list))
            {
                _values[name] = list = [];
            }

            list.Add(value);
        }
    }
}
