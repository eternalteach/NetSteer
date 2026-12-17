using System.Security.Cryptography;
using System.Text.Json;

namespace NetSteer.Contracts.Signing;

public enum VerifyFailure
{
    None,
    Malformed,
    UnsupportedAlg,
    UnknownKey,
    RevokedKey,
    BadSignature,
    WrongType,
    WrongGroup,
    NotNewer,
    NotYetValid,
    Expired,
    LifetimeTooLong,
    NotTargeted,
    Replayed,
}

public sealed record VerifyResult<T>(T? Value, VerifyFailure Failure)
    where T : class
{
    public bool Ok => Failure == VerifyFailure.None;
}

/// <summary>에이전트가 정책과 원격 명령을 받아들이기 전에 하는 확인(설계 "정책 서명", 보안 설계 2·6·13번).</summary>
public static class SignatureVerifier
{
    public static readonly TimeSpan ClockSkew = TimeSpan.FromMinutes(5);

    public static VerifyResult<PolicyDocument> VerifyPolicy(SignedEnvelope envelope, TrustedKeys keys, string myGroup, long currentVersion)
    {
        var (document, failure) = Open<PolicyDocument>(envelope, keys, PolicyDocument.TypeName);
        if (document is null)
        {
            return new VerifyResult<PolicyDocument>(null, failure);
        }

        if (!string.Equals(document.Group, myGroup, StringComparison.Ordinal))
        {
            return new VerifyResult<PolicyDocument>(null, VerifyFailure.WrongGroup);
        }

        return document.Version <= currentVersion
            ? new VerifyResult<PolicyDocument>(null, VerifyFailure.NotNewer)
            : new VerifyResult<PolicyDocument>(document, VerifyFailure.None);
    }

    public static VerifyResult<RemoteCommand> VerifyCommand(
        SignedEnvelope envelope, TrustedKeys keys, string myGroup, string myDeviceId, DateTimeOffset now, IReadOnlySet<Guid> alreadyExecuted)
    {
        ArgumentNullException.ThrowIfNull(alreadyExecuted);
        var (command, failure) = Open<RemoteCommand>(envelope, keys, RemoteCommand.TypeName);
        if (command is null)
        {
            return new VerifyResult<RemoteCommand>(null, failure);
        }

        failure = command switch
        {
            _ when !string.Equals(command.Group, myGroup, StringComparison.Ordinal) => VerifyFailure.WrongGroup,
            _ when !command.DeviceIds.Contains(myDeviceId, StringComparer.Ordinal) => VerifyFailure.NotTargeted,
            _ when command.ExpiresAt - command.IssuedAt > RemoteCommand.MaxLifetime => VerifyFailure.LifetimeTooLong,
            _ when command.IssuedAt > now + ClockSkew => VerifyFailure.NotYetValid,
            _ when now >= command.ExpiresAt => VerifyFailure.Expired,
            _ when alreadyExecuted.Contains(command.Id) => VerifyFailure.Replayed,
            _ => VerifyFailure.None,
        };
        return failure == VerifyFailure.None
            ? new VerifyResult<RemoteCommand>(command, VerifyFailure.None)
            : new VerifyResult<RemoteCommand>(null, failure);
    }

    /// <summary>
    /// 서버가 서명된 명령을 받을 때 하는 확인: 키, 서명, 종류, 발행 시각, 기한, 최대 유효 기간.
    /// 그룹·대상 PC·재사용은 서버가 자기 데이터로 따로 본다.
    /// </summary>
    public static VerifyResult<RemoteCommand> VerifyIssuedCommand(SignedEnvelope envelope, TrustedKeys keys, DateTimeOffset now)
    {
        var (command, failure) = Open<RemoteCommand>(envelope, keys, RemoteCommand.TypeName);
        if (command is null)
        {
            return new VerifyResult<RemoteCommand>(null, failure);
        }

        failure = command switch
        {
            _ when command.ExpiresAt - command.IssuedAt > RemoteCommand.MaxLifetime => VerifyFailure.LifetimeTooLong,
            _ when command.IssuedAt > now + ClockSkew => VerifyFailure.NotYetValid,
            _ when now >= command.ExpiresAt => VerifyFailure.Expired,
            _ => VerifyFailure.None,
        };
        return failure == VerifyFailure.None
            ? new VerifyResult<RemoteCommand>(command, VerifyFailure.None)
            : new VerifyResult<RemoteCommand>(null, failure);
    }

    /// <summary>키·서명을 먼저 확인하고, 그다음에야 내용을 읽는다.</summary>
    private static (T? Document, VerifyFailure Failure) Open<T>(SignedEnvelope envelope, TrustedKeys keys, string expectedType)
        where T : class, ISignedDocument
    {
        ArgumentNullException.ThrowIfNull(envelope);
        ArgumentNullException.ThrowIfNull(keys);
        if (!string.Equals(envelope.Alg, SignedEnvelope.Es256, StringComparison.Ordinal))
        {
            return (null, VerifyFailure.UnsupportedAlg);
        }

        if (keys.IsRevoked(envelope.KeyId))
        {
            return (null, VerifyFailure.RevokedKey);
        }

        if (!keys.TryGet(envelope.KeyId, out var trusted))
        {
            return (null, VerifyFailure.UnknownKey);
        }

        byte[] payload;
        byte[] signature;
        try
        {
            payload = Convert.FromBase64String(envelope.Payload);
            signature = Convert.FromBase64String(envelope.Signature);
        }
        catch (FormatException)
        {
            return (null, VerifyFailure.Malformed);
        }

        using (var key = ECDsa.Create())
        {
            key.ImportSubjectPublicKeyInfo(Convert.FromBase64String(trusted.PublicKeySpki), out _);
            if (!key.VerifyData(payload, signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation))
            {
                return (null, VerifyFailure.BadSignature);
            }
        }

        try
        {
            using var json = JsonDocument.Parse(payload);
            if (!json.RootElement.TryGetProperty("type", out var type) || type.ValueKind != JsonValueKind.String)
            {
                return (null, VerifyFailure.Malformed);
            }

            if (!string.Equals(type.GetString(), expectedType, StringComparison.Ordinal))
            {
                return (null, VerifyFailure.WrongType);
            }

            var document = json.Deserialize<T>(EnvelopeSigner.PayloadJson);
            return document is null ? (null, VerifyFailure.Malformed) : (document, VerifyFailure.None);
        }
        catch (JsonException)
        {
            return (null, VerifyFailure.Malformed);
        }
    }
}
