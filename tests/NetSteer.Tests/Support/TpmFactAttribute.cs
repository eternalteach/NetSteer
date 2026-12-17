using System.Security.Cryptography;

namespace NetSteer.Tests.Support;

/// <summary>Windows이고 TPM 공급자(Microsoft Platform Crypto Provider)를 열 수 있을 때만 실행.</summary>
public sealed class TpmFactAttribute : FactAttribute
{
    public TpmFactAttribute()
    {
        if (!OperatingSystem.IsWindows())
        {
            Skip = "Windows에서만 실행";
            return;
        }

        try
        {
            _ = CngKey.Exists("NetSteer-probe", new CngProvider("Microsoft Platform Crypto Provider"));
        }
        catch (CryptographicException ex)
        {
            Skip = "이 PC에서 TPM 공급자를 쓸 수 없음: " + ex.Message;
        }
    }
}
