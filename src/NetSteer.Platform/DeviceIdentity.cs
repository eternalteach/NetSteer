using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace NetSteer.Platform;

/// <summary>
/// 이 PC의 장치 키와 장치 인증서(설계 "PC 등록과 인증"). 키는 이 PC 밖으로 내보낼 수 없게 만들고,
/// 서버가 발급한 인증서를 그 키와 묶어 둔다. Windows에서는 로컬 컴퓨터 인증서 저장소와 CNG 키를 쓴다.
/// </summary>
public interface IDeviceIdentity
{
    /// <summary>새 P-256 키를 만들어 남겨 둔다. 같은 이름이 있으면 InvalidOperationException.</summary>
    ECDsa CreateKey(string name);

    /// <summary>남겨 둔 키. 없으면 null.</summary>
    ECDsa? OpenKey(string name);

    void DeleteKey(string name);

    /// <summary>발급받은 인증서를 키와 묶어 저장하고, 개인 키가 붙은 인증서를 돌려준다.</summary>
    X509Certificate2 Install(string keyName, X509Certificate2 certificate);

    /// <summary>저장한 인증서(개인 키 포함). 없으면 null.</summary>
    X509Certificate2? Find(string thumbprint);

    void Remove(string thumbprint);
}

/// <summary>장치 키 이름. 서비스가 만드는 이름만 받는다.</summary>
public static class DeviceKeyNames
{
    public const string Prefix = "NetSteer-Device-";

    public static string New() => Prefix + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(8));

    public static void Check(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        if (!name.StartsWith(Prefix, StringComparison.Ordinal) || name.Length != Prefix.Length + 16
            || !name[Prefix.Length..].All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f'))
        {
            throw new ArgumentException($"장치 키 이름이 아닙니다: {name}", nameof(name));
        }
    }
}
