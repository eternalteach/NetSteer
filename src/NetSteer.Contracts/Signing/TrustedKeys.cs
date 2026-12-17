using System.Security.Cryptography;

namespace NetSteer.Contracts.Signing;

/// <summary>설치 때 등록한 관리자 서명 공개 키. KeyId는 SubjectPublicKeyInfo의 SHA-256(16진수).</summary>
public sealed record TrustedKey(string KeyId, string PublicKeySpki)
{
    public static TrustedKey FromPublicKey(ECDsa key)
    {
        ArgumentNullException.ThrowIfNull(key);
        var spki = key.ExportSubjectPublicKeyInfo();
        return new TrustedKey(IdOf(spki), Convert.ToBase64String(spki));
    }

    public static TrustedKey FromSpki(string base64Spki)
    {
        var spki = Convert.FromBase64String(base64Spki);
        using var key = ECDsa.Create();
        key.ImportSubjectPublicKeyInfo(spki, out _);
        if (key.KeySize != 256)
        {
            throw new CryptographicException("서명 키는 ECDSA P-256이어야 합니다.");
        }

        return new TrustedKey(IdOf(spki), base64Spki);
    }

    public static string IdOf(ReadOnlySpan<byte> spki) => Convert.ToHexStringLower(SHA256.HashData(spki));
}

public sealed class TrustedKeys
{
    private readonly Dictionary<string, TrustedKey> _keys;
    private readonly HashSet<string> _revoked;

    public TrustedKeys(IEnumerable<TrustedKey> keys, IEnumerable<string> revokedKeyIds)
    {
        _keys = keys.ToDictionary(k => k.KeyId, StringComparer.Ordinal);
        _revoked = new HashSet<string>(revokedKeyIds, StringComparer.Ordinal);
    }

    public IReadOnlyCollection<TrustedKey> Keys => _keys.Values;

    public IReadOnlyCollection<string> Revoked => _revoked;

    public bool TryGet(string keyId, out TrustedKey key) => _keys.TryGetValue(keyId, out key!);

    public bool IsRevoked(string keyId) => _revoked.Contains(keyId);

    /// <summary>폐기 목록은 늘리기만 한다.</summary>
    public TrustedKeys WithRevoked(IEnumerable<string> keyIds) => new(_keys.Values, _revoked.Concat(keyIds));
}
