using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using NetSteer.Platform;

namespace NetSteer.Service.Agent;

/// <summary>장치 키로 인증서 요청을 만들고, 서버가 준 인증서가 정말 이 PC의 것인지 본다.</summary>
public static class DeviceCertificates
{
    public static string Csr(ECDsa key) =>
        new CertificateRequest("CN=netsteer-agent", key, HashAlgorithmName.SHA256).CreateSigningRequestPem();

    /// <summary>인증서의 이름이 장치 id이고 공개 키가 장치 키와 같을 때만 저장한다. 아니면 CryptographicException.</summary>
    public static X509Certificate2 Install(IDeviceIdentity identity, string keyName, Guid deviceId, string pem)
    {
        ArgumentNullException.ThrowIfNull(identity);
        using var key = identity.OpenKey(keyName) ?? throw new InvalidOperationException($"장치 키 '{keyName}'이 없습니다.");
        using var certificate = X509Certificate2.CreateFromPem(pem);
        var name = certificate.GetNameInfo(X509NameType.SimpleName, forIssuer: false);
        if (!string.Equals(name, deviceId.ToString("D"), StringComparison.OrdinalIgnoreCase))
        {
            throw new CryptographicException($"서버가 다른 장치({name})의 인증서를 보냈습니다.");
        }

        if (!certificate.PublicKey.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(key.ExportSubjectPublicKeyInfo()))
        {
            throw new CryptographicException("서버가 보낸 인증서의 공개 키가 이 PC의 장치 키와 다릅니다.");
        }

        return identity.Install(keyName, certificate);
    }
}
