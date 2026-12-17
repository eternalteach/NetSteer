using System.Security.Cryptography;
using System.Text.Json;
using NetSteer.Core.Configuration;

namespace NetSteer.Contracts.Signing;

/// <summary>
/// 문서를 봉투로 서명한다. 실제 배포 서명은 관리자 PC의 TPM 키(NetSteer.PolicyTool)로 하고,
/// 여기서는 ECDsa 인터페이스만 쓰므로 TPM 키(ECDsaCng)와 메모리 키를 똑같이 다룬다.
/// </summary>
public static class EnvelopeSigner
{
    internal static readonly JsonSerializerOptions PayloadJson = new(ConfigSerializer.Options) { WriteIndented = false };

    public static SignedEnvelope Sign<T>(T document, ECDsa key)
        where T : ISignedDocument
    {
        ArgumentNullException.ThrowIfNull(key);
        return SignBytes(PayloadOf(document), key);
    }

    /// <summary>문서를 서명할 바이트로 바꾼다. 서버는 이것으로 올라온 서명본이 준비한 내용과 같은지 본다.</summary>
    public static byte[] PayloadOf<T>(T document)
        where T : ISignedDocument => JsonSerializer.SerializeToUtf8Bytes(document, PayloadJson);

    public static SignedEnvelope SignBytes(byte[] payload, ECDsa key)
    {
        ArgumentNullException.ThrowIfNull(payload);
        ArgumentNullException.ThrowIfNull(key);
        var signature = key.SignData(payload, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        return new SignedEnvelope(
            TrustedKey.FromPublicKey(key).KeyId,
            SignedEnvelope.Es256,
            Convert.ToBase64String(payload),
            Convert.ToBase64String(signature));
    }
}
