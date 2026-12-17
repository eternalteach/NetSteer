using System.Text.Json;

namespace NetSteer.Service.Setup;

/// <summary>
/// MSI가 넘기는 설치 값. MSI 속성 이름을 그대로 키로 쓰는 JSON 객체를 표준 입력으로 받는다.
/// 빈 값은 "주지 않음"이고, 재설치·업그레이드에서 이미 있는 설정을 그대로 둔다는 뜻이다.
/// 등록 토큰이 기록에 남지 않도록 ToString은 값을 보여주지 않는다.
/// </summary>
public sealed class InstallValues
{
    /// <summary>받는 속성 이름. 그 밖의 이름은 오타일 수 있어 거부한다.</summary>
    public static IReadOnlyList<string> Properties { get; } =
    [
        "MODE", "GROUP", "SERVER_URL", "SERVER_PIN", "SERVER_CA", "ENROLL_TOKEN", "POLICY_URL", "POLICY_KEYS",
        "PROTECTED_FILE", "OPERATORS", "INSTALL_DRIVER", "ORIGINAL_DATABASE",
    ];

    private InstallValues()
    {
    }

    public string? Mode { get; private init; }

    public string? Group { get; private init; }

    public string? ServerUrl { get; private init; }

    public string? ServerPin { get; private init; }

    /// <summary>사내 CA 인증서(PEM) 파일. 상대 경로면 MSI가 있는 폴더 기준.</summary>
    public string? ServerCa { get; private init; }

    public string? EnrollToken { get; private init; }

    public string? PolicyUrl { get; private init; }

    /// <summary>정책·명령 서명 공개 키 파일들. 상대 경로면 MSI가 있는 폴더 기준.</summary>
    public IReadOnlyList<string> PolicyKeys { get; private init; } = [];

    public string? ProtectedFile { get; private init; }

    public IReadOnlyList<string> Operators { get; private init; } = [];

    /// <summary>"CORP\ops;;"처럼 빈 이름이 섞였는지. 그대로 지나가면 운영자를 빠뜨린 것을 모른다.</summary>
    public bool HasEmptyOperator { get; private init; }

    public bool InstallDriver { get; private init; }

    /// <summary>상대 경로를 풀 기준 폴더(MSI 파일이 있는 폴더). 없으면 상대 경로를 받지 않는다.</summary>
    public string? SourceFolder { get; private init; }

    public bool HasManagedValues =>
        Group is not null || ServerUrl is not null || ServerPin is not null || ServerCa is not null || EnrollToken is not null
        || PolicyUrl is not null || PolicyKeys.Count > 0;

    /// <summary>JSON 객체를 읽는다. 모양이 틀리거나 모르는 이름이 있으면 FormatException(값은 메시지에 넣지 않는다).</summary>
    public static InstallValues FromJson(string json)
    {
        Dictionary<string, string?>? raw;
        try
        {
            raw = JsonSerializer.Deserialize<Dictionary<string, string?>>(json);
        }
        catch (JsonException ex)
        {
            // JsonException 메시지에는 위치만 있고 값은 없지만, 혹시 몰라 위치만 옮긴다.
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
        static IReadOnlyList<string> Split(string? value) =>
            value is null ? [] : [.. value.Split([';', ','], StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)];

        var operators = Get("OPERATORS");
        var database = Get("ORIGINAL_DATABASE");
        return new InstallValues
        {
            Mode = Get("MODE"),
            Group = Get("GROUP"),
            ServerUrl = Get("SERVER_URL"),
            ServerPin = Get("SERVER_PIN"),
            ServerCa = Get("SERVER_CA"),
            EnrollToken = Get("ENROLL_TOKEN"),
            PolicyUrl = Get("POLICY_URL"),
            PolicyKeys = [.. (Get("POLICY_KEYS") ?? "").Split(';', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)],
            ProtectedFile = Get("PROTECTED_FILE"),
            Operators = Split(operators),
            HasEmptyOperator = operators is not null && operators.Split([';', ','], StringSplitOptions.TrimEntries).Any(o => o.Length == 0),
            InstallDriver = Get("INSTALL_DRIVER") is "1",
            SourceFolder = database is null ? null : Path.GetDirectoryName(database),
        };
    }

    /// <summary>값 없이 어떤 속성을 받았는지만 보여준다.</summary>
    public override string ToString()
    {
        var given = new List<string>();
        void Add(string name, bool present)
        {
            if (present)
            {
                given.Add(name);
            }
        }

        Add("MODE", Mode is not null);
        Add("GROUP", Group is not null);
        Add("SERVER_URL", ServerUrl is not null);
        Add("SERVER_PIN", ServerPin is not null);
        Add("SERVER_CA", ServerCa is not null);
        Add("ENROLL_TOKEN", EnrollToken is not null);
        Add("POLICY_URL", PolicyUrl is not null);
        Add("POLICY_KEYS", PolicyKeys.Count > 0);
        Add("PROTECTED_FILE", ProtectedFile is not null);
        Add("OPERATORS", Operators.Count > 0);
        Add("INSTALL_DRIVER", InstallDriver);
        return $"설치 값({string.Join(", ", given)})";
    }
}
