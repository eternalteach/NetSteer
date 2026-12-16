using System.Security.Cryptography;

namespace NetSteer.Platform;

/// <summary>서명 키. KeyId는 공개 키 SPKI의 SHA-256(16진수 소문자), PublicKeySpki는 base64.</summary>
public sealed record SigningKeyInfo(string Name, string KeyId, string PublicKeySpki);

/// <summary>
/// 관리자 서명 키 보관소. 실제 구현은 TPM(Windows의 Microsoft Platform Crypto Provider)이고, 키는 밖으로 꺼낼 수 없다.
/// Open이 돌려주는 ECDsa로 서명하면 계산은 TPM 안에서 한다.
/// </summary>
public interface ISigningKeyStore
{
    /// <summary>같은 이름이 있으면 InvalidOperationException.</summary>
    SigningKeyInfo Create(string name);

    SigningKeyInfo? Find(string name);

    /// <summary>없으면 InvalidOperationException.</summary>
    ECDsa Open(string name);
}

public static class SigningKeyNames
{
    /// <summary>키 이름은 영문, 숫자, '-', '_'만, 64자까지.</summary>
    public static void Check(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        if (name.Length is 0 or > 64 || !name.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_'))
        {
            throw new ArgumentException("키 이름은 영문, 숫자, '-', '_'로 64자까지 쓸 수 있습니다.", nameof(name));
        }
    }
}
