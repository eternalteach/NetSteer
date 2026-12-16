using System.Net.Http;
using System.Text.Json;
using NetSteer.Contracts.Signing;

namespace NetSteer.Service;

/// <summary>정책 파일을 받는 곳(공유 폴더 경로 또는 HTTPS 주소).</summary>
public interface IPolicySource
{
    Task<string> ReadAsync(CancellationToken cancellationToken);
}

public sealed class FilePolicySource(string path) : IPolicySource
{
    public Task<string> ReadAsync(CancellationToken cancellationToken) => File.ReadAllTextAsync(path, cancellationToken);
}

public sealed class HttpsPolicySource(HttpClient http, Uri uri) : IPolicySource
{
    public Task<string> ReadAsync(CancellationToken cancellationToken) =>
        uri.Scheme == Uri.UriSchemeHttps
            ? http.GetStringAsync(uri, cancellationToken)
            : throw new InvalidOperationException("정책 주소는 HTTPS만 받습니다.");

    public static IPolicySource For(string location, HttpClient http) =>
        Uri.TryCreate(location, UriKind.Absolute, out var uri) && (uri.Scheme == Uri.UriSchemeHttps || uri.Scheme == Uri.UriSchemeHttp)
            ? new HttpsPolicySource(http, uri)
            : new FilePolicySource(location);
}

/// <summary>마지막으로 받은 정책 봉투와 폐기 키 목록. C:\ProgramData\NetSteer\policy\.</summary>
public sealed class PolicyStore(string directory)
{
    private string PolicyPath => Path.Combine(directory, "current.policy.json");

    private string RevokedPath => Path.Combine(directory, "revoked-keys.json");

    public string? LoadEnvelopeJson() => File.Exists(PolicyPath) ? File.ReadAllText(PolicyPath) : null;

    public void SaveEnvelopeJson(string json) => WriteAtomic(PolicyPath, json);

    public IReadOnlyList<string> LoadRevoked() =>
        File.Exists(RevokedPath) ? JsonSerializer.Deserialize<List<string>>(File.ReadAllText(RevokedPath)) ?? [] : [];

    /// <summary>폐기 목록은 늘리기만 한다.</summary>
    public void AddRevoked(IEnumerable<string> keyIds)
    {
        var all = LoadRevoked().Concat(keyIds).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();
        WriteAtomic(RevokedPath, JsonSerializer.Serialize(all));
    }

    private void WriteAtomic(string path, string text)
    {
        Directory.CreateDirectory(directory);
        var temp = path + ".tmp";
        File.WriteAllText(temp, text);
        File.Move(temp, path, overwrite: true);
    }
}

public enum PolicyFetchOutcome
{
    Updated,
    Unchanged,

    /// <summary>받기 실패나 서명 오류. 마지막 정책을 그대로 쓴다.</summary>
    Kept,
}

public sealed record PolicyFetchResult(PolicyFetchOutcome Outcome, PolicyDocument? Policy, string? Reason);

/// <summary>
/// 정책을 받아 서명·그룹·버전을 확인하고, 통과한 것만 저장한다(설계 "정책 파일 받기와 안전장치").
/// </summary>
public sealed class PolicyFetcher(IPolicySource source, PolicyStore store, TrustedKeys installedKeys, string group)
{
    public PolicyDocument? Current { get; private set; }

    private TrustedKeys Keys => installedKeys.WithRevoked(store.LoadRevoked());

    /// <summary>시작할 때 저장해 둔 정책을 다시 확인해 읽는다. 확인에 실패하면 없는 것으로 본다.</summary>
    public PolicyDocument? LoadStored()
    {
        var json = store.LoadEnvelopeJson();
        if (json is null)
        {
            return null;
        }

        try
        {
            var result = SignatureVerifier.VerifyPolicy(SignedEnvelope.FromJson(json), Keys, group, long.MinValue);
            Current = result.Ok ? result.Value : null;
        }
        catch (JsonException)
        {
            // 저장 파일이 깨졌으면 정책이 없는 것으로 보고 다음 받기를 기다린다.
            Current = null;
        }

        return Current;
    }

    public async Task<PolicyFetchResult> FetchAsync(CancellationToken cancellationToken)
    {
        Current ??= LoadStored();
        string json;
        try
        {
            json = await source.ReadAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or HttpRequestException or InvalidOperationException or TaskCanceledException)
        {
            return new PolicyFetchResult(PolicyFetchOutcome.Kept, Current, $"정책을 받지 못함: {ex.Message}");
        }

        SignedEnvelope envelope;
        try
        {
            envelope = SignedEnvelope.FromJson(json);
        }
        catch (JsonException ex)
        {
            return new PolicyFetchResult(PolicyFetchOutcome.Kept, Current, $"정책 파일 형식 오류({nameof(VerifyFailure.Malformed)}): {ex.Message}");
        }

        var result = SignatureVerifier.VerifyPolicy(envelope, Keys, group, Current?.Version ?? long.MinValue);
        if (!result.Ok)
        {
            return result.Failure == VerifyFailure.NotNewer && Current is not null
                ? new PolicyFetchResult(PolicyFetchOutcome.Unchanged, Current, null)
                : new PolicyFetchResult(PolicyFetchOutcome.Kept, Current, $"정책 확인 실패: {result.Failure}");
        }

        store.AddRevoked(result.Value!.RevokedKeyIds);
        store.SaveEnvelopeJson(json);
        Current = result.Value;
        return new PolicyFetchResult(PolicyFetchOutcome.Updated, Current, null);
    }
}
