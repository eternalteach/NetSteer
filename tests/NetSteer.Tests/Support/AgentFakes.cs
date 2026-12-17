using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using NetSteer.Contracts.Agent;
using NetSteer.Platform;
using NetSteer.Service.Agent;

namespace NetSteer.Tests.Support;

/// <summary>메모리 안 장치 키와 인증서 저장소. Windows 저장소 대신 쓴다.</summary>
internal sealed class MemoryDeviceIdentity : IDeviceIdentity, IDisposable
{
    public Dictionary<string, ECDsa> Keys { get; } = new(StringComparer.Ordinal);

    public Dictionary<string, X509Certificate2> Certificates { get; } = new(StringComparer.OrdinalIgnoreCase);

    public ECDsa CreateKey(string name)
    {
        DeviceKeyNames.Check(name);
        if (Keys.ContainsKey(name))
        {
            throw new InvalidOperationException("이미 있음");
        }

        Keys[name] = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return OpenKey(name)!;
    }

    public ECDsa? OpenKey(string name)
    {
        if (!Keys.TryGetValue(name, out var key))
        {
            return null;
        }

        // 호출하는 쪽이 Dispose해도 저장소의 키는 남도록 복사본을 준다.
        var copy = ECDsa.Create();
        copy.ImportParameters(key.ExportParameters(includePrivateParameters: true));
        return copy;
    }

    public void DeleteKey(string name)
    {
        if (Keys.Remove(name, out var key))
        {
            key.Dispose();
        }
    }

    public X509Certificate2 Install(string keyName, X509Certificate2 certificate)
    {
        using var linked = certificate.CopyWithPrivateKey(Keys[keyName]);
        var stored = X509CertificateLoader.LoadPkcs12(linked.Export(X509ContentType.Pkcs12), null, X509KeyStorageFlags.Exportable);
        Certificates[stored.Thumbprint] = stored;
        return Find(stored.Thumbprint)!;
    }

    public X509Certificate2? Find(string thumbprint) =>
        Certificates.TryGetValue(thumbprint, out var c) ? X509CertificateLoader.LoadPkcs12(c.Export(X509ContentType.Pkcs12), null, X509KeyStorageFlags.Exportable) : null;

    public void Remove(string thumbprint)
    {
        if (Certificates.Remove(thumbprint, out var c))
        {
            c.Dispose();
        }
    }

    public void Dispose()
    {
        foreach (var key in Keys.Values)
        {
            key.Dispose();
        }

        foreach (var certificate in Certificates.Values)
        {
            certificate.Dispose();
        }
    }
}

/// <summary>회사 서버 흉내. 자기 장치 CA로 인증서를 발급하고, 받은 요청과 보고를 남긴다.</summary>
internal sealed class FakeAgentApi : IAgentApi, IDisposable
{
    private readonly ECDsa _caKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly X509Certificate2 _ca;
    private readonly Func<DateTimeOffset> _now;

    public FakeAgentApi(Func<DateTimeOffset> now)
    {
        _now = now;
        var request = new CertificateRequest("CN=Fake Device CA", _caKey, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        _ca = request.CreateSelfSigned(now().AddDays(-1), now().AddYears(5));
    }

    public Guid DeviceId { get; } = Guid.NewGuid();

    public List<EnrollRequest> Enrolls { get; } = [];

    public List<EnrollStatusRequest> StatusChecks { get; } = [];

    public List<StatusReport> Reports { get; } = [];

    public List<string> CheckInThumbprints { get; } = [];

    public List<RenewRequest> Renewals { get; } = [];

    public EnrollState State { get; set; } = EnrollState.Pending;

    public string? RefuseToken { get; set; }

    /// <summary>다음 응답부터 돌려줄 체크인 응답들. 비면 빈 응답.</summary>
    public Queue<CheckInResponse> Responses { get; } = new();

    /// <summary>설정하면 모든 요청이 이 예외로 실패한다(서버에 닿지 못함, 401 등).</summary>
    public Exception? Failure { get; set; }

    public Exception? RenewFailure { get; set; }

    public TimeSpan Lifetime { get; set; } = TimeSpan.FromDays(365);

    /// <summary>승인 응답에 넣을 인증서를 바꾼다(다른 장치·다른 키 시험).</summary>
    public Func<string, string>? TamperCertificate { get; set; }

    private string? _csr;

    public Task<EnrollResponse> EnrollAsync(EnrollRequest request, CancellationToken cancellationToken)
    {
        Fail();
        Enrolls.Add(request);
        if (request.Token == RefuseToken)
        {
            throw new AgentApiException(HttpStatusCode.BadRequest, "등록 토큰이 맞지 않거나 쓸 수 없습니다.");
        }

        _csr = request.Csr;
        return Task.FromResult(new EnrollResponse(DeviceId, EnrollState.Pending));
    }

    public Task<EnrollStatusResponse> EnrollStatusAsync(EnrollStatusRequest request, CancellationToken cancellationToken)
    {
        Fail();
        StatusChecks.Add(request);
        using var key = KeyOf(_csr!);
        if (request.DeviceId != DeviceId || !key.VerifyData(EnrollmentProof.Bytes(request.DeviceId, request.Timestamp), Convert.FromBase64String(request.Signature), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation))
        {
            throw new AgentApiException(HttpStatusCode.NotFound, "없음");
        }

        if (State != EnrollState.Approved)
        {
            return Task.FromResult(new EnrollStatusResponse(State));
        }

        var pem = Issue(_csr!, DeviceId);
        return Task.FromResult(new EnrollStatusResponse(EnrollState.Approved) { Certificate = TamperCertificate?.Invoke(pem) ?? pem, IssuerCertificate = _ca.ExportCertificatePem() });
    }

    public Task<CheckInResponse> CheckInAsync(X509Certificate2 certificate, StatusReport report, CancellationToken cancellationToken)
    {
        Fail();
        Assert.True(certificate.HasPrivateKey);
        CheckInThumbprints.Add(certificate.Thumbprint);
        Reports.Add(AgentJson.Parse<StatusReport>(AgentJson.Serialize(report)));
        return Task.FromResult(Responses.Count > 0 ? Responses.Dequeue() : new CheckInResponse());
    }

    public Task<RenewResponse> RenewAsync(X509Certificate2 certificate, RenewRequest request, CancellationToken cancellationToken)
    {
        Fail();
        if (RenewFailure is not null)
        {
            throw RenewFailure;
        }

        Renewals.Add(request);
        return Task.FromResult(new RenewResponse(Issue(request.Csr, DeviceId), _ca.ExportCertificatePem()));
    }

    public string Issue(string csr, Guid deviceId)
    {
        var request = CertificateRequest.LoadSigningRequestPem(csr, HashAlgorithmName.SHA256, CertificateRequestLoadOptions.Default);
        var issued = new CertificateRequest(new X500DistinguishedName($"CN={deviceId:D}"), request.PublicKey, HashAlgorithmName.SHA256);
        using var certificate = issued.Create(_ca.SubjectName, X509SignatureGenerator.CreateForECDsa(_caKey), _now().AddMinutes(-5), _now() + Lifetime, RandomNumberGenerator.GetBytes(16));
        return certificate.ExportCertificatePem();
    }

    public void Dispose()
    {
        _ca.Dispose();
        _caKey.Dispose();
    }

    private static ECDsa KeyOf(string csr) =>
        CertificateRequest.LoadSigningRequestPem(csr, HashAlgorithmName.SHA256, CertificateRequestLoadOptions.Default).PublicKey.GetECDsaPublicKey()!;

    private void Fail()
    {
        if (Failure is not null)
        {
            throw Failure;
        }
    }
}
