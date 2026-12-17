using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using NetSteer.Core.Addressing;

namespace NetSteer.Server.Hosting;

/// <summary>서버 MSI가 넘기는 설치 값. 빈 값은 "주지 않음"(업그레이드 때 기존 값을 그대로 둔다). ToString은 비밀번호를 보여주지 않는다.</summary>
public sealed class ServerSetupValues
{
    public static IReadOnlyList<string> Properties { get; } =
        ["DATA_DIR", "SERVER_NAMES", "ADMIN_RANGES", "CERT_FILE", "CERT_PASSWORD", "ORIGINAL_DATABASE"];

    private ServerSetupValues()
    {
    }

    public string? DataDirectory { get; private init; }

    public IReadOnlyList<string>? ServerNames { get; private init; }

    public IReadOnlyList<string>? AdminRanges { get; private init; }

    public string? CertificateFile { get; private init; }

    public string? CertificatePassword { get; private init; }

    public string? SourceFolder { get; private init; }

    public static ServerSetupValues FromJson(string json)
    {
        Dictionary<string, string?>? raw;
        try
        {
            raw = JsonSerializer.Deserialize<Dictionary<string, string?>>(json);
        }
        catch (JsonException ex)
        {
            throw new FormatException($"설치 값을 읽지 못했습니다(JSON 객체가 아님, 줄 {ex.LineNumber}, 위치 {ex.BytePositionInLine}).", ex);
        }

        if (raw is null)
        {
            throw new FormatException("설치 값이 비어 있습니다.");
        }

        var unknown = raw.Keys.Where(k => !Properties.Contains(k, StringComparer.Ordinal)).Order(StringComparer.Ordinal).ToList();
        if (unknown.Count > 0)
        {
            throw new FormatException($"모르는 설치 속성: {string.Join(", ", unknown)}");
        }

        string? Get(string name) => raw.TryGetValue(name, out var v) && !string.IsNullOrWhiteSpace(v) ? v.Trim() : null;
        IReadOnlyList<string>? List(string name) =>
            Get(name) is { } v ? [.. v.Split([';', ','], StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)] : null;
        var database = Get("ORIGINAL_DATABASE");
        return new ServerSetupValues
        {
            DataDirectory = Get("DATA_DIR"),
            ServerNames = List("SERVER_NAMES"),
            AdminRanges = List("ADMIN_RANGES"),
            CertificateFile = Get("CERT_FILE"),
            CertificatePassword = raw.TryGetValue("CERT_PASSWORD", out var p) && !string.IsNullOrEmpty(p) ? p : null,
            SourceFolder = database is null ? null : Path.GetDirectoryName(database),
        };
    }

    public override string ToString()
    {
        var given = new List<string>();
        if (DataDirectory is not null) { given.Add("DATA_DIR"); }
        if (ServerNames is not null) { given.Add("SERVER_NAMES"); }
        if (AdminRanges is not null) { given.Add("ADMIN_RANGES"); }
        if (CertificateFile is not null) { given.Add("CERT_FILE"); }
        if (CertificatePassword is not null) { given.Add("CERT_PASSWORD"); }
        return $"설치 값({string.Join(", ", given)})";
    }
}

public sealed record ServerSetupReport(IReadOnlyList<string> Problems)
{
    public bool Ok => Problems.Count == 0;

    /// <summary>설정을 저장한 뒤 열어 둘 방화벽 규칙(저장한 포트와 관리 화면 대역 그대로).</summary>
    public IReadOnlyList<FirewallRule> Firewall { get; init; } = [];
}

/// <summary>들어오는 TCP 연결을 허용하는 규칙. RemoteAddresses가 비면 어디서나.</summary>
public sealed record FirewallRule(string Name, int Port, IReadOnlyList<string> RemoteAddresses);

/// <summary>서버 프로그램이 쓰는 Windows 방화벽 규칙. 이름이 정해져 있어 바꾸거나 지울 때 다른 규칙은 건드리지 않는다.</summary>
public interface IServerFirewall
{
    /// <summary>NetSteer 서버 규칙을 모두 지우고 주어진 규칙만 둔다.</summary>
    void Replace(IReadOnlyList<FirewallRule> rules);

    void RemoveAll();
}

/// <summary>데이터 폴더와 설정 파일 권한. 인증서 비밀번호가 들어 있어 SYSTEM과 Administrators만 읽게 한다.</summary>
public interface IServerFileAccess
{
    void ProtectFolder(string path);

    void WriteSecret(string path, string text);
}

/// <summary>
/// 프로그램 폴더의 appsettings.Production.json에 NetSteer 절을 쓴다(서비스로 돌 때 기본 환경이 Production이라 함께 읽힌다).
/// 이미 있으면 준 값만 바꾼다. 회사 인증서(PFX)는 데이터 폴더로 복사한다.
/// </summary>
public static class ServerSetup
{
    public const string FileName = "appsettings.Production.json";
    public const string CertificateFileName = "server.pfx";
    public const string AgentRuleName = "NetSteer Server - PC API";
    public const string AdminRuleName = "NetSteer Server - Admin site";

    /// <summary>
    /// 저장한 설정에서 방화벽 규칙을 만든다. PC 연결 포트는 어디서나, 관리 화면 포트는 허용 대역에서만.
    /// 허용 대역이 없으면 관리 화면은 서버 자신에서만 열리므로(서버가 막음) 규칙을 두지 않는다.
    /// </summary>
    public static IReadOnlyList<FirewallRule> FirewallRules(JsonObject section)
    {
        ArgumentNullException.ThrowIfNull(section);
        var agentPort = Port(section["AgentApi"], new AgentApiOptions().Port);
        var admin = section["AdminSite"] as JsonObject;
        var adminPort = Port(admin, new AdminSiteOptions().Port);
        var ranges = (admin?["AllowedRanges"] as JsonArray)?.Select(r => (string?)r).OfType<string>().ToList() ?? [];
        var rules = new List<FirewallRule> { new(AgentRuleName, agentPort, []) };
        if (ranges.Count > 0)
        {
            rules.Add(new FirewallRule(AdminRuleName, adminPort, ranges));
        }

        return rules;
    }

    private static int Port(JsonNode? section, int fallback) =>
        section?["Port"] is JsonValue value && value.TryGetValue<int>(out var port) ? port : fallback;

    public static ServerSetupReport Apply(ServerSetupValues values, string contentRoot, string defaultDataDirectory, IServerFileAccess access)
    {
        ArgumentNullException.ThrowIfNull(values);
        ArgumentNullException.ThrowIfNull(access);
        var problems = new List<string>();
        var path = Path.Combine(contentRoot, FileName);
        var root = File.Exists(path) ? JsonNode.Parse(File.ReadAllText(path)) as JsonObject ?? [] : [];
        var section = root[ServerOptions.Section] as JsonObject ?? [];

        var data = values.DataDirectory ?? (string?)section["DataDirectory"] ?? defaultDataDirectory;
        if (!Path.IsPathFullyQualified(data))
        {
            problems.Add($"DATA_DIR는 전체 경로여야 합니다(받은 값: {data}).");
        }

        foreach (var name in values.ServerNames ?? [])
        {
            if (Uri.CheckHostName(name) is UriHostNameType.Unknown or UriHostNameType.Basic)
            {
                problems.Add($"SERVER_NAMES의 \"{name}\"은 서버 이름이나 주소가 아닙니다.");
            }
        }

        foreach (var range in values.AdminRanges ?? [])
        {
            if (!IpPrefix.TryParse(range, out _))
            {
                problems.Add($"ADMIN_RANGES의 \"{range}\"는 주소 대역(예: 10.1.0.0/24)이 아닙니다.");
            }
        }

        byte[]? pfx = null;
        if (values.CertificateFile is not null)
        {
            pfx = ReadCertificate(values, problems);
        }
        else if (values.CertificatePassword is not null)
        {
            problems.Add("CERT_PASSWORD는 CERT_FILE과 함께 주세요.");
        }

        if (problems.Count > 0)
        {
            return new ServerSetupReport(problems);
        }

        var before = root.ToJsonString();
        section["DataDirectory"] = data;
        if (values.ServerNames is not null)
        {
            section["ServerNames"] = new JsonArray([.. values.ServerNames.Select(n => (JsonNode)n)]);
        }

        if (values.AdminRanges is not null)
        {
            var admin = section["AdminSite"] as JsonObject ?? [];
            admin["AllowedRanges"] = new JsonArray([.. values.AdminRanges.Select(r => (JsonNode)r)]);
            section["AdminSite"] = admin;
        }

        access.ProtectFolder(data);
        if (pfx is not null)
        {
            var copy = Path.Combine(data, CertificateFileName);
            File.WriteAllBytes(copy, pfx);
            section["Certificate"] = copy;
            section["CertificatePassword"] = values.CertificatePassword;
        }

        root[ServerOptions.Section] = section;
        if (root.ToJsonString() != before || !File.Exists(path))
        {
            access.WriteSecret(path, root.ToJsonString(new JsonSerializerOptions { WriteIndented = true }));
        }

        return new ServerSetupReport([]) { Firewall = FirewallRules(section) };
    }

    private static byte[]? ReadCertificate(ServerSetupValues v, List<string> problems)
    {
        var file = v.CertificateFile!;
        if (!Path.IsPathFullyQualified(file))
        {
            if (v.SourceFolder is null)
            {
                problems.Add($"CERT_FILE의 상대 경로 \"{file}\"를 풀 기준 폴더(MSI 위치)를 모릅니다. 전체 경로를 주세요.");
                return null;
            }

            file = Path.GetFullPath(file, v.SourceFolder);
        }

        try
        {
            var bytes = File.ReadAllBytes(file);
            using var certificate = X509CertificateLoader.LoadPkcs12(bytes, v.CertificatePassword);
            if (!certificate.HasPrivateKey)
            {
                problems.Add($"CERT_FILE \"{file}\"에 개인 키가 없습니다.");
                return null;
            }

            return bytes;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            problems.Add($"CERT_FILE \"{file}\"을 읽지 못했습니다: {ex.Message}");
        }
        catch (CryptographicException)
        {
            // 예외 메시지에 비밀번호는 없지만, 이유는 둘 중 하나라 직접 쓴다.
            problems.Add($"CERT_FILE \"{file}\"을 열지 못했습니다. PFX 파일인지, CERT_PASSWORD가 맞는지 확인하세요.");
        }

        return null;
    }
}

/// <summary>
/// 서버 MSI가 부르는 명령. 종료 코드: 0 성공, 1 실패, 2 사용법 오류.
/// setup: 값은 표준 입력(JSON)으로만 받고, 설정을 저장한 뒤 방화벽 규칙을 맞춘다.
/// uninstall: 방화벽 규칙만 지운다(데이터와 설정은 남긴다).
/// </summary>
public static class ServerSetupCommand
{
    public static bool IsCommand(string[] args) =>
        args is [var first, ..] && (first.Equals("setup", StringComparison.OrdinalIgnoreCase) || first.Equals("uninstall", StringComparison.OrdinalIgnoreCase));

    public static async Task<int> RunAsync(string[] args, TextReader input, TextWriter output, TextWriter error, string contentRoot, string defaultDataDirectory, IServerFileAccess access, IServerFirewall firewall)
    {
        ArgumentNullException.ThrowIfNull(args);
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(error);
        ArgumentNullException.ThrowIfNull(firewall);
        if (args is [var command] && command.Equals("uninstall", StringComparison.OrdinalIgnoreCase))
        {
            firewall.RemoveAll();
            await output.WriteLineAsync("방화벽 규칙을 지웠습니다. 데이터 폴더와 설정 파일은 남겨 둡니다.").ConfigureAwait(false);
            return 0;
        }

        if (args.Length != 1 || !args[0].Equals("setup", StringComparison.OrdinalIgnoreCase))
        {
            await error.WriteLineAsync("setup은 값을 명령줄로 받지 않습니다. 설치 값(JSON)을 표준 입력으로 넘기세요.").ConfigureAwait(false);
            return 2;
        }

        ServerSetupValues values;
        try
        {
            values = ServerSetupValues.FromJson(await input.ReadToEndAsync().ConfigureAwait(false));
        }
        catch (FormatException ex)
        {
            await error.WriteLineAsync(ex.Message).ConfigureAwait(false);
            return 1;
        }

        await output.WriteLineAsync($"받은 {values}").ConfigureAwait(false);
        var report = ServerSetup.Apply(values, contentRoot, defaultDataDirectory, access);
        foreach (var problem in report.Problems)
        {
            await error.WriteLineAsync("설치 값 오류: " + problem).ConfigureAwait(false);
        }

        if (!report.Ok)
        {
            return 1;
        }

        await output.WriteLineAsync("서버 설정을 저장했습니다.").ConfigureAwait(false);
        firewall.Replace(report.Firewall);
        foreach (var rule in report.Firewall)
        {
            var from = rule.RemoteAddresses.Count == 0 ? "어디서나" : string.Join(", ", rule.RemoteAddresses);
            await output.WriteLineAsync($"방화벽: TCP {rule.Port} 허용({from})").ConfigureAwait(false);
        }

        return 0;
    }
}

/// <summary>Windows 권한: SYSTEM과 Administrators만.</summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsServerFileAccess : IServerFileAccess
{
    public void ProtectFolder(string path)
    {
        Directory.CreateDirectory(path);
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        foreach (var sid in AdminsOnly())
        {
            security.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        }

        new DirectoryInfo(path).SetAccessControl(security);
    }

    public void WriteSecret(string path, string text)
    {
        // 덮어쓰면 기존 파일 권한이 남으므로 지우고 좁은 권한으로 새로 만든다.
        File.Delete(path);
        var security = new FileSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        foreach (var sid in AdminsOnly())
        {
            security.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl, AccessControlType.Allow));
        }

        using var stream = new FileInfo(path).Create(FileMode.CreateNew, FileSystemRights.Write, FileShare.None, 4096, FileOptions.WriteThrough, security);
        stream.Write(Encoding.UTF8.GetBytes(text));
    }

    private static SecurityIdentifier[] AdminsOnly() =>
    [
        new(WellKnownSidType.LocalSystemSid, null),
        new(WellKnownSidType.BuiltinAdministratorsSid, null),
    ];
}

/// <summary>netsh로 규칙을 바꾼다. 규칙은 이 서버 실행 파일에만 적용한다.</summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsServerFirewall(string program) : IServerFirewall
{
    public void Replace(IReadOnlyList<FirewallRule> rules)
    {
        ArgumentNullException.ThrowIfNull(rules);
        RemoveAll();
        foreach (var rule in rules)
        {
            var remote = rule.RemoteAddresses.Count == 0 ? "any" : string.Join(',', rule.RemoteAddresses);
            Netsh(mustSucceed: true, "advfirewall", "firewall", "add", "rule", $"name={rule.Name}", "dir=in", "action=allow", "protocol=TCP",
                $"localport={rule.Port.ToString(System.Globalization.CultureInfo.InvariantCulture)}", $"remoteip={remote}", $"program={program}", "enable=yes", "profile=any");
        }
    }

    public void RemoveAll()
    {
        // 규칙이 없으면 netsh가 1을 돌려주므로 지울 때는 결과를 보지 않는다.
        Netsh(mustSucceed: false, "advfirewall", "firewall", "delete", "rule", $"name={ServerSetup.AgentRuleName}");
        Netsh(mustSucceed: false, "advfirewall", "firewall", "delete", "rule", $"name={ServerSetup.AdminRuleName}");
    }

    private static void Netsh(bool mustSucceed, params string[] args)
    {
        var start = new System.Diagnostics.ProcessStartInfo("netsh.exe")
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        foreach (var arg in args)
        {
            start.ArgumentList.Add(arg);
        }

        using var process = System.Diagnostics.Process.Start(start) ?? throw new InvalidOperationException("netsh를 시작하지 못했습니다.");
        var output = process.StandardOutput.ReadToEnd() + process.StandardError.ReadToEnd();
        process.WaitForExit();
        if (mustSucceed && process.ExitCode != 0)
        {
            throw new InvalidOperationException($"방화벽 규칙을 만들지 못했습니다(netsh {process.ExitCode}): {output.Trim()}");
        }
    }
}
