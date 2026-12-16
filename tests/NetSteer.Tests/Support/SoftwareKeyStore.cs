using System.Security.Cryptography;
using NetSteer.Platform;

namespace NetSteer.Tests.Support;

/// <summary>테스트용 메모리 키 보관소. 제품에는 소프트웨어 키가 없다(TPM만).</summary>
internal sealed class SoftwareKeyStore : ISigningKeyStore, IDisposable
{
    private readonly Dictionary<string, ECDsa> _keys = new(StringComparer.Ordinal);

    public SigningKeyInfo Create(string name)
    {
        SigningKeyNames.Check(name);
        if (_keys.ContainsKey(name))
        {
            throw new InvalidOperationException($"키 '{name}'이 이미 있습니다.");
        }

        _keys[name] = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return Find(name)!;
    }

    public SigningKeyInfo? Find(string name)
    {
        if (!_keys.TryGetValue(name, out var key))
        {
            return null;
        }

        var spki = key.ExportSubjectPublicKeyInfo();
        return new SigningKeyInfo(name, Convert.ToHexStringLower(SHA256.HashData(spki)), Convert.ToBase64String(spki));
    }

    public ECDsa Open(string name)
    {
        if (!_keys.TryGetValue(name, out var key))
        {
            throw new InvalidOperationException($"키 '{name}'이 없습니다.");
        }

        var copy = ECDsa.Create();
        copy.ImportParameters(key.ExportParameters(includePrivateParameters: true));
        return copy;
    }

    public void Dispose()
    {
        foreach (var key in _keys.Values)
        {
            key.Dispose();
        }
    }
}
