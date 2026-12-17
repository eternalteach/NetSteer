using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using NetSteer.Contracts.Agent;

namespace NetSteer.Server.Tests.Support;

/// <summary>시험용 PC: 키를 만들고, 인증서 요청과 등록 확인 서명을 만든다.</summary>
public sealed class FakeAgent : IDisposable
{
    public FakeAgent(string name = "DEV-PC-01")
    {
        Name = name;
        Key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    }

    public string Name { get; }

    public ECDsa Key { get; private set; }

    public Guid DeviceId { get; set; }

    public X509Certificate2? Certificate { get; private set; }

    public string Csr() => new CertificateRequest("CN=netsteer-agent", Key, HashAlgorithmName.SHA256).CreateSigningRequestPem();

    public EnrollRequest Enroll(string token) => new(token, Name, Csr());

    public EnrollStatusRequest Status(DateTimeOffset at, ECDsa? signer = null) =>
        new(DeviceId, at, Convert.ToBase64String((signer ?? Key).SignData(EnrollmentProof.Bytes(DeviceId, at), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)));

    public void Install(string pem)
    {
        Certificate?.Dispose();
        using var publicOnly = X509Certificate2.CreateFromPem(pem);
        Certificate = publicOnly.CopyWithPrivateKey(Key);
    }

    /// <summary>갱신용 새 키. 새 인증서는 <see cref="Install"/>로 넣는다.</summary>
    public void NewKey()
    {
        Key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    }

    public StatusReport Report(long policyVersion = 0, params CommandResult[] results) => new()
    {
        DeviceId = DeviceId.ToString("D"),
        DeviceName = Name,
        AgentVersion = "1.0.0",
        WindowsVersion = "10.0.26100",
        PolicyVersion = policyVersion,
        PrimaryNetworkId = "corp",
        Adapters = [new AdapterReport(NetSteer.Core.Host.AdapterKind.Ethernet, "corp", true, true)],
        CommandResults = results,
        ReportedAt = DateTimeOffset.UnixEpoch,
    };

    public void Dispose()
    {
        Certificate?.Dispose();
        Key.Dispose();
    }
}
