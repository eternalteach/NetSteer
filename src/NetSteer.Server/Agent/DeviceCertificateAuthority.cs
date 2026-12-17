using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using NetSteer.Server.Hosting;

namespace NetSteer.Server.Agent;

/// <summary>
/// 장치 인증서 발급. 결정(2026-12-17): 서버 자체 CA로 발급하고, 나중에 사내 CA로 바꿀 수 있게 이 인터페이스 뒤에 둔다.
/// 이 CA는 "등록된 PC"인지만 증명한다. 정책과 명령은 관리자 PC의 TPM 서명이 있어야 하므로 이 키로 위조할 수 없다.
/// </summary>
public interface IDeviceCertificateIssuer
{
    X509Certificate2 IssuerCertificate { get; }

    X509Certificate2 Issue(Guid deviceId, string publicKeySpki, DateTimeOffset now);

    /// <summary>이 발급자가 낸, 기한 안의 클라이언트 인증서인지.</summary>
    bool Validate(X509Certificate2 certificate, DateTimeOffset now);
}

public sealed class LocalDeviceCertificateAuthority : IDeviceCertificateIssuer, IDisposable
{
    public static readonly TimeSpan DeviceCertificateLifetime = TimeSpan.FromDays(365);

    private const string ClientAuthOid = "1.3.6.1.5.5.7.3.2";
    private const string CertificateFile = "device-ca.crt";
    private const string KeyFile = "device-ca.key";

    private readonly X509Certificate2 _ca;

    public LocalDeviceCertificateAuthority(string directory, KeyProtector protector, TimeProvider time)
    {
        ArgumentNullException.ThrowIfNull(protector);
        ArgumentNullException.ThrowIfNull(time);
        Directory.CreateDirectory(directory);
        var certPath = Path.Combine(directory, CertificateFile);
        var keyPath = Path.Combine(directory, KeyFile);
        if (File.Exists(certPath) != File.Exists(keyPath))
        {
            throw new InvalidOperationException($"장치 CA 파일이 하나만 있습니다({certPath}, {keyPath}). 둘 다 복원하거나 둘 다 지워야 합니다. 지우면 등록된 PC를 모두 다시 등록해야 합니다.");
        }

        _ca = File.Exists(certPath) ? Load(certPath, keyPath, protector) : Create(certPath, keyPath, protector, time.GetUtcNow());
    }

    public X509Certificate2 IssuerCertificate => _ca;

    public X509Certificate2 Issue(Guid deviceId, string publicKeySpki, DateTimeOffset now)
    {
        var publicKey = PublicKey.CreateFromSubjectPublicKeyInfo(Convert.FromBase64String(publicKeySpki), out _);
        var request = new CertificateRequest(new X500DistinguishedName($"CN={deviceId:D}"), publicKey, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid(ClientAuthOid)], false));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(publicKey, false));
        request.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(_ca, true, false));
        var serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7F;
        return request.Create(_ca, now.AddMinutes(-5), now + DeviceCertificateLifetime, serial);
    }

    public bool Validate(X509Certificate2 certificate, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(_ca);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.VerificationTime = now.UtcDateTime;
        chain.ChainPolicy.VerificationTimeIgnored = false;
        chain.ChainPolicy.ApplicationPolicy.Add(new Oid(ClientAuthOid));
        return chain.Build(certificate)
            && chain.ChainElements.Count == 2
            && chain.ChainElements[1].Certificate.RawDataMemory.Span.SequenceEqual(_ca.RawDataMemory.Span);
    }

    public void Dispose() => _ca.Dispose();

    private static X509Certificate2 Load(string certPath, string keyPath, KeyProtector protector)
    {
        using var publicOnly = X509Certificate2.CreateFromPem(File.ReadAllText(certPath));
        using var key = ECDsa.Create();
        key.ImportPkcs8PrivateKey(protector.Unprotect(File.ReadAllText(keyPath)), out _);
        return publicOnly.CopyWithPrivateKey(key);
    }

    private static X509Certificate2 Create(string certPath, string keyPath, KeyProtector protector, DateTimeOffset now)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=NetSteer Device CA", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        var ca = request.CreateSelfSigned(now.AddDays(-1), now.AddYears(20));
        File.WriteAllText(keyPath, protector.Protect(key.ExportPkcs8PrivateKey()));
        File.WriteAllText(certPath, ca.ExportCertificatePem());
        return ca;
    }
}

/// <summary>PC가 보낸 인증서 요청(PKCS#10)을 읽는다. 요청 서명이 맞아야(키를 가진 쪽이 만든 요청이어야) 받아들인다.</summary>
public static class CertificateSigningRequests
{
    public const int MaxPemLength = 8192;

    /// <summary>P-256 공개 키의 SubjectPublicKeyInfo(base64). 잘못된 요청이면 <see cref="CryptographicException"/>.</summary>
    public static string ReadPublicKey(string csrPem)
    {
        if (string.IsNullOrWhiteSpace(csrPem) || csrPem.Length > MaxPemLength)
        {
            throw new CryptographicException("인증서 요청이 비어 있거나 너무 깁니다.");
        }

        CertificateRequest request;
        try
        {
            request = CertificateRequest.LoadSigningRequestPem(csrPem, HashAlgorithmName.SHA256);
        }
        catch (Exception ex) when (ex is ArgumentException or AsnContentException or PlatformNotSupportedException)
        {
            // Windows(CNG)는 곡선 위에 없는 점이 든 공개 키를 PlatformNotSupportedException으로 알린다.
            throw new CryptographicException("인증서 요청을 읽을 수 없습니다.", ex);
        }

        ECDsa? read;
        try
        {
            read = request.PublicKey.GetECDsaPublicKey();
        }
        catch (PlatformNotSupportedException ex)
        {
            throw new CryptographicException("인증서 요청의 공개 키를 읽을 수 없습니다.", ex);
        }

        using var key = read ?? throw new CryptographicException("장치 키는 ECDSA여야 합니다.");
        return key.KeySize == 256
            ? Convert.ToBase64String(request.PublicKey.ExportSubjectPublicKeyInfo())
            : throw new CryptographicException("장치 키는 ECDSA P-256이어야 합니다.");
    }
}
