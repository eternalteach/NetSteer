using Microsoft.AspNetCore.DataProtection;

namespace NetSteer.Server.Hosting;

/// <summary>
/// 서버가 가진 비밀(장치 CA 키, 서버 TLS 키, TOTP 비밀)을 ASP.NET Core Data Protection으로 암호화해 저장한다.
/// Windows에서는 Data Protection 키 자체도 DPAPI(컴퓨터 범위)로 보호한다.
/// </summary>
public sealed class KeyProtector(IDataProtectionProvider provider)
{
    private readonly IDataProtector _protector = provider.CreateProtector("NetSteer.Server.Secrets.v1");

    public string Protect(ReadOnlySpan<byte> secret) => _protector.Protect(Convert.ToBase64String(secret));

    public byte[] Unprotect(string protectedText) => Convert.FromBase64String(_protector.Unprotect(protectedText));
}
