using System.Runtime.Versioning;
using System.Security.Cryptography;

namespace NetSteer.Platform.Windows;

/// <summary>
/// TPM 안의 ECDSA P-256 키(CNG "Microsoft Platform Crypto Provider", 현재 사용자 범위, 내보내기 불가).
/// TPM이 없거나 이 공급자를 쓸 수 없으면 CryptographicException을 그대로 올린다. 소프트웨어 키로 대신하지 않는다.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class TpmSigningKeyStore : ISigningKeyStore
{
    private const string Prefix = "NetSteer-";
    private static readonly CngProvider Provider = new("Microsoft Platform Crypto Provider");

    public SigningKeyInfo Create(string name)
    {
        SigningKeyNames.Check(name);
        if (CngKey.Exists(Prefix + name, Provider))
        {
            throw new InvalidOperationException($"키 '{name}'이 이미 있습니다.");
        }

        var parameters = new CngKeyCreationParameters
        {
            Provider = Provider,
            ExportPolicy = CngExportPolicies.None,
            KeyUsage = CngKeyUsages.Signing,
        };
        using var key = CngKey.Create(CngAlgorithm.ECDsaP256, Prefix + name, parameters);
        return Describe(name, key);
    }

    public SigningKeyInfo? Find(string name)
    {
        SigningKeyNames.Check(name);
        if (!CngKey.Exists(Prefix + name, Provider))
        {
            return null;
        }

        using var key = CngKey.Open(Prefix + name, Provider);
        return Describe(name, key);
    }

    public ECDsa Open(string name)
    {
        SigningKeyNames.Check(name);
        if (!CngKey.Exists(Prefix + name, Provider))
        {
            throw new InvalidOperationException($"키 '{name}'이 이 PC의 TPM에 없습니다. keygen으로 먼저 만드세요.");
        }

        using var key = CngKey.Open(Prefix + name, Provider);
        return new ECDsaCng(key); // 핸들을 복제하므로 key는 여기서 닫아도 된다.
    }

    /// <summary>CI 정리용. 실제 도구에는 지우는 명령을 두지 않는다.</summary>
    internal static void Delete(string name)
    {
        using var key = CngKey.Open(Prefix + name, Provider);
        key.Delete();
    }

    private static SigningKeyInfo Describe(string name, CngKey key)
    {
        using var ecdsa = new ECDsaCng(key);
        var spki = ecdsa.ExportSubjectPublicKeyInfo();
        return new SigningKeyInfo(name, Convert.ToHexStringLower(SHA256.HashData(spki)), Convert.ToBase64String(spki));
    }
}
