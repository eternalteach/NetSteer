using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using NetSteer.Platform;
using NetSteer.Platform.Windows;
using NetSteer.Service.Agent;
using NetSteer.Tests.Support;

namespace NetSteer.Tests.Platform;

/// <summary>실제 Windows 저장소: 내보내기 불가 장치 키, 로컬 컴퓨터 개인 저장소의 인증서.</summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsDeviceIdentityTests
{
    [WindowsAdminFact]
    public void Device_key_cannot_be_exported_and_the_installed_certificate_signs_with_it()
    {
        var identity = new WindowsDeviceIdentity();
        var name = DeviceKeyNames.New();
        string? thumbprint = null;
        try
        {
            using var key = identity.CreateKey(name);
            Assert.ThrowsAny<CryptographicException>(() => key.ExportParameters(includePrivateParameters: true));
            Assert.Throws<InvalidOperationException>(() => identity.CreateKey(name));

            var deviceId = Guid.NewGuid();
            using var caKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using var ca = new CertificateRequest("CN=Test Device CA", caKey, HashAlgorithmName.SHA256).CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
            var csr = CertificateRequest.LoadSigningRequestPem(DeviceCertificates.Csr(key), HashAlgorithmName.SHA256);
            using var issued = new CertificateRequest(new X500DistinguishedName($"CN={deviceId:D}"), csr.PublicKey, HashAlgorithmName.SHA256)
                .Create(ca.SubjectName, X509SignatureGenerator.CreateForECDsa(caKey), DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(10), RandomNumberGenerator.GetBytes(16));

            using var installed = DeviceCertificates.Install(identity, name, deviceId, issued.ExportCertificatePem());
            thumbprint = installed.Thumbprint;
            using var found = identity.Find(thumbprint);
            Assert.NotNull(found);
            Assert.True(found.HasPrivateKey);
            using var privateKey = found.GetECDsaPrivateKey()!;
            byte[] data = [1, 2, 3];
            var signature = privateKey.SignData(data, HashAlgorithmName.SHA256);
            using var publicKey = found.GetECDsaPublicKey()!;
            Assert.True(publicKey.VerifyData(data, signature, HashAlgorithmName.SHA256));
        }
        finally
        {
            if (thumbprint is not null)
            {
                identity.Remove(thumbprint);
                Assert.Null(identity.Find(thumbprint));
            }

            identity.DeleteKey(name);
            Assert.Null(identity.OpenKey(name));
        }
    }
}
