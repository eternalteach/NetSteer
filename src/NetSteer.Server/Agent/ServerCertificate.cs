using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using NetSteer.Server.Hosting;

namespace NetSteer.Server.Agent;

/// <summary>
/// 서버 TLS 인증서. 설정에 PFX가 있으면 그것을 쓰고, 없으면 처음 시작할 때 자체 서명 인증서를 만든다.
/// PC는 MSI에 넣은 공개 키 지문(<see cref="Fingerprint"/>)이나 사내 CA로 이 서버를 확인한다.
/// </summary>
public sealed class ServerCertificate : IDisposable
{
    private const string ServerAuthOid = "1.3.6.1.5.5.7.3.1";

    public ServerCertificate(ServerOptions options, string dataDirectory, KeyProtector protector, TimeProvider time)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(protector);
        ArgumentNullException.ThrowIfNull(time);
        if (!string.IsNullOrWhiteSpace(options.Certificate))
        {
            Certificate = X509CertificateLoader.LoadPkcs12FromFile(Path.GetFullPath(options.Certificate, dataDirectory), options.CertificatePassword);
            SelfSigned = false;
        }
        else
        {
            Directory.CreateDirectory(dataDirectory);
            var certPath = Path.Combine(dataDirectory, "server.crt");
            var keyPath = Path.Combine(dataDirectory, "server.key");
            Certificate = File.Exists(certPath) && File.Exists(keyPath)
                ? Load(certPath, keyPath, protector)
                : Create(certPath, keyPath, protector, options.ServerNames, time.GetUtcNow());
            SelfSigned = true;
        }

        Fingerprint = FingerprintOf(Certificate);
    }

    public X509Certificate2 Certificate { get; }

    public bool SelfSigned { get; }

    /// <summary>서버 공개 키(SubjectPublicKeyInfo)의 SHA-256, 16진수. MSI의 서버 확인 값.</summary>
    public string Fingerprint { get; }

    public static string FingerprintOf(X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        return Convert.ToHexStringLower(SHA256.HashData(certificate.PublicKey.ExportSubjectPublicKeyInfo()));
    }

    public void Dispose() => Certificate.Dispose();

    private static X509Certificate2 Load(string certPath, string keyPath, KeyProtector protector)
    {
        using var publicOnly = X509Certificate2.CreateFromPem(File.ReadAllText(certPath));
        using var key = ECDsa.Create();
        key.ImportPkcs8PrivateKey(protector.Unprotect(File.ReadAllText(keyPath)), out _);
        return ForTls(publicOnly.CopyWithPrivateKey(key));
    }

    private static X509Certificate2 Create(string certPath, string keyPath, KeyProtector protector, IEnumerable<string> names, DateTimeOffset now)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=NetSteer Server", key, HashAlgorithmName.SHA256);
        var san = new SubjectAlternativeNameBuilder();
        foreach (var name in names.Append("localhost").Append(Environment.MachineName).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            if (System.Net.IPAddress.TryParse(name, out var ip))
            {
                san.AddIpAddress(ip);
            }
            else
            {
                san.AddDnsName(name);
            }
        }

        san.AddIpAddress(System.Net.IPAddress.Loopback);
        request.CertificateExtensions.Add(san.Build());
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid(ServerAuthOid)], false));
        using var created = request.CreateSelfSigned(now.AddDays(-1), now.AddYears(5));
        File.WriteAllText(keyPath, protector.Protect(key.ExportPkcs8PrivateKey()));
        File.WriteAllText(certPath, created.ExportCertificatePem());
        return ForTls(created);
    }

    /// <summary>Windows의 SChannel은 메모리 안 키(임시 키)를 TLS에 쓰지 못하므로 PFX로 한 번 왕복한다.</summary>
    private static X509Certificate2 ForTls(X509Certificate2 certificate) =>
        X509CertificateLoader.LoadPkcs12(certificate.Export(X509ContentType.Pkcs12), null);
}
