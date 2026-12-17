using System.Text.Json;
using NetSteer.Contracts.Signing;
using NetSteer.Core.Configuration;
using NetSteer.Platform;

namespace NetSteer.App.Core;

/// <summary>
/// 정책 편집 모드: 정책 본문(또는 이전 서명본)을 열어 같은 화면으로 고치고, 버전을 올려 TPM 키로 서명한다.
/// 서명본을 열면 그것이 비교 기준(이전 서명본)이 되고 새 버전은 그보다 1 높다.
/// </summary>
public sealed class PolicyEditSession
{
    private PolicyDocument _base;

    private PolicyEditSession(PolicyDocument @base, PolicyDocument? previous)
    {
        _base = @base;
        Previous = previous;
        Group = @base.Group;
        Locks = @base.Locks;
        Protected = @base.Protected;
        Draft.LoadConfig(@base.Settings);
    }

    /// <summary>비교 기준. 서명본을 열었을 때만 있다.</summary>
    public PolicyDocument? Previous { get; }

    public SettingsDraft Draft { get; } = new();

    public string Group { get; set; }

    public PolicyLocks Locks { get; set; }

    public ProtectedAdditions Protected { get; set; }

    /// <summary>서명할 버전. 이전 서명본이 있으면 그보다 1 높고, 본문만 열었으면 본문의 버전.</summary>
    public long Version => Previous is { } p ? Math.Max(p.Version + 1, _base.Version) : _base.Version;

    public static PolicyEditSession New(string group) =>
        new(new PolicyDocument { Group = group, Version = 1, Settings = new NetSteerConfig() }, null);

    /// <summary>
    /// 본문과 비교 기준을 따로 주고 연다(관리 서버 웹 화면: 마지막 배포본을 기준으로, 준비해 둔 본문이나 마지막 배포본을 고친다).
    /// </summary>
    public static PolicyEditSession Continue(PolicyDocument body, PolicyDocument? previous)
    {
        ArgumentNullException.ThrowIfNull(body);
        return new PolicyEditSession(body, previous);
    }

    /// <summary>서명본이면 본문을 꺼내 비교 기준으로 삼는다(서명은 PC가 확인한다. 여기서는 관리자 자신의 파일을 읽을 뿐).</summary>
    public static PolicyEditSession Open(string json)
    {
        ArgumentNullException.ThrowIfNull(json);
        using var parsed = JsonDocument.Parse(json);
        var signed = parsed.RootElement.TryGetProperty("payload", out _) && parsed.RootElement.TryGetProperty("signature", out _);
        var document = SigningRequests.ReadPolicy(json);
        return new PolicyEditSession(document, signed ? document : null);
    }

    public PolicyDocument Build() => _base with
    {
        Group = Group,
        Version = Version,
        Locks = Locks,
        Protected = Protected,
        Settings = Draft.Combined,
    };

    public IReadOnlyList<string> Summary() => PolicyComparer.Describe(Previous, Build());

    public IReadOnlyList<string> Errors(string signingKeyId) => SigningRequests.CheckPolicy(Build(), Previous, signingKeyId);

    /// <summary>서명하지 않은 본문(netsteer-policy sign으로 나중에 서명).</summary>
    public string BodyJson() => JsonSerializer.Serialize(Build(), ConfigSerializer.Options);

    /// <summary>오류가 없으면 서명본을 돌려주고, 그다음 버전 편집을 위해 이 서명본을 새 기준으로 삼지 않는다(파일을 다시 열면 된다).</summary>
    public (SignedEnvelope? Envelope, IReadOnlyList<string> Errors) Sign(ISigningKeyStore keys, string keyName)
    {
        ArgumentNullException.ThrowIfNull(keys);
        var info = keys.Find(keyName);
        if (info is null)
        {
            return (null, [$"키 '{keyName}'이 이 PC의 TPM에 없습니다."]);
        }

        var errors = Errors(info.KeyId);
        if (errors.Count > 0)
        {
            return (null, errors);
        }

        var document = Build();
        using var key = keys.Open(keyName);
        var envelope = EnvelopeSigner.Sign(document, key);
        _base = document;
        return (envelope, []);
    }
}
