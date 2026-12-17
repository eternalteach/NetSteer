using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using NetSteer.Contracts.Signing;
using NetSteer.Core.Configuration;
using NetSteer.Core.Planning;
using NetSteer.Service.Agent;

namespace NetSteer.Service.Setup;

/// <summary>설치 결과. Problems가 있으면 아무것도 쓰지 않았다. 어느 쪽에도 등록 토큰 값은 들어가지 않는다.</summary>
public sealed record SetupReport(IReadOnlyList<string> Problems, IReadOnlyList<string> Notes)
{
    public bool Ok => Problems.Count == 0;
}

/// <summary>
/// 설치 값을 검사하고 C:\ProgramData\NetSteer에 서비스가 읽는 형식 그대로 쓴다.
/// 먼저 기존 설정에 준 값만 덮어 합친 결과를 검사하고, 모두 맞을 때만 쓴다.
/// </summary>
public sealed class InstallSetup(ServiceFiles files, IFolderAccess? access = null)
{
    public const string CaFileName = "server-ca.pem";
    private const int MaxTokenLength = 512;

    public SetupReport Apply(InstallValues values)
    {
        ArgumentNullException.ThrowIfNull(values);
        var problems = new List<string>();
        var notes = new List<string>();

        var existing = files.LoadConfig();
        var management = Merge(existing.Management, values, problems);

        // 파일 값은 모두 먼저 읽어 둔다. 하나라도 틀리면 아무것도 쓰지 않는다.
        var keys = ReadKeys(values, problems);
        var caPem = values.ServerCa is null ? null : ReadCa(values, problems);
        var protectedMore = values.ProtectedFile is null ? null : ReadProtected(values, problems);
        if (caPem is not null)
        {
            management = management with { ServerCaFile = Path.Combine(files.Root, CaFileName), ServerPin = values.ServerPin };
        }

        CheckOperators(values, problems);
        if (problems.Count == 0)
        {
            Check(management, values, keys.Count + ExistingKeyCount(), problems, notes);
        }

        if (values.InstallDriver)
        {
            notes.Add("앱별 경로 드라이버는 아직 이 설치 파일에 들어 있지 않습니다(설계의 2단계). INSTALL_DRIVER는 무시했습니다.");
        }

        if (problems.Count > 0)
        {
            return new SetupReport(problems, notes);
        }

        Write(existing, management, values, keys, caPem, protectedMore);
        return new SetupReport([], notes);
    }

    private static ManagementSettings Merge(ManagementSettings? current, InstallValues v, List<string> problems)
    {
        var m = current ?? new ManagementSettings();
        if (v.Mode is not null)
        {
            if (v.Mode.Equals("managed", StringComparison.OrdinalIgnoreCase))
            {
                m = m with { Mode = ManagementMode.Managed };
            }
            else if (v.Mode.Equals("standalone", StringComparison.OrdinalIgnoreCase))
            {
                m = m with { Mode = ManagementMode.Standalone };
            }
            else
            {
                problems.Add($"MODE는 standalone 또는 managed여야 합니다(받은 값: {v.Mode}).");
            }
        }

        return m with
        {
            Group = v.Group ?? m.Group,
            ServerUrl = v.ServerUrl ?? m.ServerUrl,
            ServerPin = v.ServerPin ?? (v.ServerCa is null ? m.ServerPin : null),
            ServerCaFile = v.ServerCa is null ? (v.ServerPin is null ? m.ServerCaFile : null) : m.ServerCaFile,
            PolicyUrl = v.PolicyUrl ?? m.PolicyUrl,
        };
    }

    private static void Check(ManagementSettings m, InstallValues v, int keyCount, List<string> problems, List<string> notes)
    {
        if (m.Mode != ManagementMode.Managed)
        {
            if (v.HasManagedValues)
            {
                problems.Add("관리 모드 값(GROUP, SERVER_URL, POLICY_URL, POLICY_KEYS, ENROLL_TOKEN 등)은 MODE=managed일 때만 씁니다.");
            }

            return;
        }

        if (string.IsNullOrWhiteSpace(m.Group))
        {
            problems.Add("관리 모드에는 GROUP(정책 그룹)이 있어야 합니다.");
        }

        if (m.ServerUrl is null && m.PolicyUrl is null)
        {
            problems.Add("관리 모드에는 SERVER_URL(중앙 서버) 또는 POLICY_URL(공유 정책 파일)이 있어야 합니다.");
        }

        if (m.ServerUrl is not null)
        {
            if (!Uri.TryCreate(m.ServerUrl, UriKind.Absolute, out var server) || server.Scheme != Uri.UriSchemeHttps)
            {
                problems.Add($"SERVER_URL은 https 주소여야 합니다(받은 값: {m.ServerUrl}).");
            }

            var hasPin = !string.IsNullOrWhiteSpace(m.ServerPin);
            var hasCa = !string.IsNullOrWhiteSpace(m.ServerCaFile);
            if (hasPin && hasCa)
            {
                problems.Add("서버 확인 값은 SERVER_PIN과 SERVER_CA 중 하나만 주세요.");
            }
            else if (!hasPin && !hasCa)
            {
                problems.Add("SERVER_URL을 쓰려면 서버 확인 값(SERVER_PIN 또는 SERVER_CA)이 있어야 합니다.");
            }
            else if (hasPin && !IsPin(m.ServerPin!))
            {
                problems.Add("SERVER_PIN은 서버 공개 키 SHA-256 지문(16진수 64자, ':'로 나눠도 됨)이어야 합니다.");
            }
        }
        else if (v.EnrollToken is not null)
        {
            problems.Add("ENROLL_TOKEN은 SERVER_URL(중앙 서버)이 있을 때만 씁니다.");
        }

        if (v.EnrollToken is { } token && (token.Length > MaxTokenLength || token.Any(char.IsWhiteSpace)))
        {
            problems.Add("ENROLL_TOKEN 모양이 틀렸습니다(공백 없이 512자 이하).");
        }

        if (keyCount == 0)
        {
            problems.Add("관리 모드에는 정책 서명 공개 키(POLICY_KEYS)가 하나 이상 있어야 합니다.");
        }
        else if (keyCount == 1)
        {
            notes.Add("정책 서명 공개 키가 1개입니다. 키를 잃을 때를 대비해 2개 이상 넣기를 권합니다.");
        }
    }

    private static void CheckOperators(InstallValues v, List<string> problems)
    {
        if (v.HasEmptyOperator)
        {
            problems.Add("OPERATORS에 빈 이름이 있습니다(;를 두 번 썼는지 확인하세요).");
        }
    }

    private static bool IsPin(string pin)
    {
        var hex = new string([.. pin.Where(c => c is not (':' or ' ' or '-'))]);
        return hex.Length == 64 && hex.All(Uri.IsHexDigit);
    }

    private int ExistingKeyCount() =>
        Directory.Exists(files.KeysDirectory) ? Directory.GetFiles(files.KeysDirectory, "*.pub").Length : 0;

    private static string? Resolve(InstallValues v, string name, string path, List<string> problems)
    {
        if (Path.IsPathFullyQualified(path))
        {
            return path;
        }

        if (v.SourceFolder is null)
        {
            problems.Add($"{name}의 상대 경로 \"{path}\"를 풀 기준 폴더(MSI 위치)를 모릅니다. 전체 경로를 주세요.");
            return null;
        }

        return Path.GetFullPath(path, v.SourceFolder);
    }

    private static string? ReadText(InstallValues v, string name, string path, List<string> problems)
    {
        var full = Resolve(v, name, path, problems);
        if (full is null)
        {
            return null;
        }

        try
        {
            return File.ReadAllText(full);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            problems.Add($"{name} 파일 \"{full}\"을 읽지 못했습니다: {ex.Message}");
            return null;
        }
    }

    private static List<TrustedKey> ReadKeys(InstallValues v, List<string> problems)
    {
        var keys = new List<TrustedKey>();
        foreach (var path in v.PolicyKeys)
        {
            var text = ReadText(v, "POLICY_KEYS", path, problems);
            if (text is null)
            {
                continue;
            }

            try
            {
                keys.Add(TrustedKey.FromSpki(SpkiBase64(text)));
            }
            catch (Exception ex) when (ex is FormatException or CryptographicException)
            {
                problems.Add($"POLICY_KEYS \"{path}\"는 ECDSA P-256 공개 키가 아닙니다: {ex.Message}");
            }
        }

        return keys;
    }

    /// <summary>netsteer-policy가 만드는 base64 한 줄, 또는 "-----BEGIN PUBLIC KEY-----" 형식.</summary>
    private static string SpkiBase64(string text)
    {
        var lines = text.Split('\n', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)
            .Where(l => !l.StartsWith("-----", StringComparison.Ordinal));
        return string.Concat(lines);
    }

    private static string? ReadCa(InstallValues v, List<string> problems)
    {
        var pem = ReadText(v, "SERVER_CA", v.ServerCa!, problems);
        if (pem is null)
        {
            return null;
        }

        try
        {
            using var _ = X509Certificate2.CreateFromPem(pem);
            return pem;
        }
        catch (CryptographicException ex)
        {
            problems.Add($"SERVER_CA \"{v.ServerCa}\"는 PEM 인증서가 아닙니다: {ex.Message}");
            return null;
        }
    }

    private static ProtectedList? ReadProtected(InstallValues v, List<string> problems)
    {
        var json = ReadText(v, "PROTECTED_FILE", v.ProtectedFile!, problems);
        if (json is null)
        {
            return null;
        }

        try
        {
            return JsonSerializer.Deserialize<ProtectedList>(json, ConfigSerializer.Options)
                ?? throw new JsonException("비어 있음");
        }
        catch (JsonException ex)
        {
            problems.Add($"PROTECTED_FILE \"{v.ProtectedFile}\"을 읽지 못했습니다: {ex.Message}");
            return null;
        }
    }

    private void Write(NetSteerConfig existing, ManagementSettings management, InstallValues v, List<TrustedKey> keys, string? caPem, ProtectedList? protectedMore)
    {
        Directory.CreateDirectory(files.Root);
        var updated = existing with { Management = existing.Management is null && management == new ManagementSettings() ? null : management };
        if (updated != existing)
        {
            AtomicFile.Write(files.ConfigPath, ConfigSerializer.Serialize(updated));
        }

        foreach (var key in keys)
        {
            var path = Path.Combine(files.KeysDirectory, key.KeyId + ".pub");
            if (!File.Exists(path))
            {
                AtomicFile.Write(path, key.PublicKeySpki);
            }
        }

        if (caPem is not null)
        {
            AtomicFile.Write(Path.Combine(files.Root, CaFileName), caPem);
        }

        if (protectedMore is not null)
        {
            var current = File.Exists(files.ProtectedPath)
                ? JsonSerializer.Deserialize<ProtectedList>(File.ReadAllText(files.ProtectedPath), ConfigSerializer.Options) ?? new ProtectedList()
                : new ProtectedList();
            AtomicFile.Write(files.ProtectedPath, JsonSerializer.Serialize(current.Add(protectedMore), ConfigSerializer.Options));
        }

        if (v.EnrollToken is not null)
        {
            var tokenPath = new AgentFiles(files.Root).TokenPath;
            if (access is null)
            {
                AtomicFile.Write(tokenPath, v.EnrollToken);
            }
            else
            {
                access.WriteSecret(tokenPath, v.EnrollToken);
            }
        }
    }
}
