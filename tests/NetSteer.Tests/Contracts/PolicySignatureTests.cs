using System.Security.Cryptography;
using System.Text;
using NetSteer.Contracts.Signing;
using NetSteer.Core.Configuration;
using NetSteer.Tests.Support;

namespace NetSteer.Tests.Contracts;

public sealed class PolicySignatureTests : IDisposable
{
    private readonly ECDsa _adminA = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly ECDsa _adminB = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly ECDsa _stranger = ECDsa.Create(ECCurve.NamedCurves.nistP256);

    public void Dispose()
    {
        _adminA.Dispose();
        _adminB.Dispose();
        _stranger.Dispose();
    }

    private TrustedKeys Trusted(params string[] revoked) =>
        new([TrustedKey.FromPublicKey(_adminA), TrustedKey.FromPublicKey(_adminB)], revoked);

    private static PolicyDocument Policy(string group = "team-a", long version = 12) => new()
    {
        Group = group,
        Version = version,
        Locks = new PolicyLocks { AllowLocalRules = true },
        Settings = Configs.Example(),
    };

    [Fact]
    public void Policy_signed_by_trusted_key_for_my_group_and_newer_version_is_accepted()
    {
        var envelope = EnvelopeSigner.Sign(Policy(), _adminA);

        var result = SignatureVerifier.VerifyPolicy(envelope, Trusted(), myGroup: "team-a", currentVersion: 11);

        Assert.True(result.Ok);
        Assert.Equal(12, result.Value!.Version);
        Assert.Equal(4, result.Value.Settings.Rules.Count);
    }

    [Fact]
    public void Envelope_survives_json_round_trip_byte_for_byte()
    {
        var envelope = EnvelopeSigner.Sign(Policy(), _adminB);

        var reread = SignedEnvelope.FromJson(envelope.ToJson());

        Assert.True(SignatureVerifier.VerifyPolicy(reread, Trusted(), "team-a", 0).Ok);
    }

    [Fact]
    public void Tampered_payload_is_rejected()
    {
        var envelope = EnvelopeSigner.Sign(Policy(), _adminA);
        var json = Encoding.UTF8.GetString(Convert.FromBase64String(envelope.Payload)).Replace("10.0.0.0/8", "0.0.0.0/1", StringComparison.Ordinal);
        var tampered = envelope with { Payload = Convert.ToBase64String(Encoding.UTF8.GetBytes(json)) };

        Assert.Equal(VerifyFailure.BadSignature, SignatureVerifier.VerifyPolicy(tampered, Trusted(), "team-a", 0).Failure);
    }

    [Fact]
    public void Unknown_and_revoked_keys_are_rejected()
    {
        var byStranger = EnvelopeSigner.Sign(Policy(), _stranger);
        var byA = EnvelopeSigner.Sign(Policy(), _adminA);

        Assert.Equal(VerifyFailure.UnknownKey, SignatureVerifier.VerifyPolicy(byStranger, Trusted(), "team-a", 0).Failure);
        Assert.Equal(VerifyFailure.RevokedKey, SignatureVerifier.VerifyPolicy(byA, Trusted(TrustedKey.FromPublicKey(_adminA).KeyId), "team-a", 0).Failure);
    }

    [Fact]
    public void Stranger_cannot_reuse_trusted_key_id()
    {
        var forged = EnvelopeSigner.Sign(Policy(), _stranger) with { KeyId = TrustedKey.FromPublicKey(_adminA).KeyId };

        Assert.Equal(VerifyFailure.BadSignature, SignatureVerifier.VerifyPolicy(forged, Trusted(), "team-a", 0).Failure);
    }

    [Fact]
    public void Other_group_and_same_or_older_version_are_rejected()
    {
        var envelope = EnvelopeSigner.Sign(Policy(group: "team-b", version: 12), _adminA);
        var same = EnvelopeSigner.Sign(Policy(version: 12), _adminA);

        Assert.Equal(VerifyFailure.WrongGroup, SignatureVerifier.VerifyPolicy(envelope, Trusted(), "team-a", 0).Failure);
        Assert.Equal(VerifyFailure.NotNewer, SignatureVerifier.VerifyPolicy(same, Trusted(), "team-a", 12).Failure);
    }

    [Fact]
    public void Command_envelope_is_not_accepted_as_policy()
    {
        var command = new RemoteCommand
        {
            Id = Guid.NewGuid(),
            Kind = CommandKind.Reapply,
            Group = "team-a",
            DeviceIds = ["pc-1"],
            IssuedAt = DateTimeOffset.UnixEpoch,
            ExpiresAt = DateTimeOffset.UnixEpoch.AddMinutes(10),
        };

        var envelope = EnvelopeSigner.Sign(command, _adminA);

        Assert.Equal(VerifyFailure.WrongType, SignatureVerifier.VerifyPolicy(envelope, Trusted(), "team-a", 0).Failure);
    }

    [Theory]
    [InlineData("not base64!")]
    [InlineData("e30=")]   // {} : 형식이 없음
    public void Malformed_payload_is_rejected(string payload)
    {
        var envelope = EnvelopeSigner.Sign(Policy(), _adminA) with { Payload = payload };

        var failure = SignatureVerifier.VerifyPolicy(envelope, Trusted(), "team-a", 0).Failure;

        Assert.True(failure is VerifyFailure.Malformed or VerifyFailure.BadSignature);
    }
}
