using System.Security.Cryptography;
using NetSteer.Contracts.Signing;

namespace NetSteer.Tests.Contracts;

public sealed class CommandSignatureTests : IDisposable
{
    private static readonly DateTimeOffset Now = new(2026, 12, 16, 10, 0, 0, TimeSpan.Zero);
    private readonly ECDsa _admin = ECDsa.Create(ECCurve.NamedCurves.nistP256);

    public void Dispose() => _admin.Dispose();

    private TrustedKeys Trusted => new([TrustedKey.FromPublicKey(_admin)], []);

    private static RemoteCommand Command(DateTimeOffset? issued = null, TimeSpan? lifetime = null, params string[] devices) => new()
    {
        Id = Guid.Parse("11111111-2222-3333-4444-555555555555"),
        Kind = CommandKind.ResetToDefaults,
        Group = "team-a",
        DeviceIds = devices.Length == 0 ? ["pc-1"] : devices,
        IssuedAt = issued ?? Now.AddMinutes(-1),
        ExpiresAt = (issued ?? Now.AddMinutes(-1)) + (lifetime ?? RemoteCommand.DefaultLifetime),
    };

    private VerifyFailure Verify(RemoteCommand command, DateTimeOffset? now = null, IReadOnlySet<Guid>? executed = null) =>
        SignatureVerifier.VerifyCommand(EnvelopeSigner.Sign(command, _admin), Trusted, "team-a", "pc-1", now ?? Now, executed ?? new HashSet<Guid>()).Failure;

    [Fact]
    public void Server_side_check_accepts_a_valid_command_for_any_group_and_pcs()
    {
        var result = SignatureVerifier.VerifyIssuedCommand(EnvelopeSigner.Sign(Command(null, null, "pc-7", "pc-8"), _admin), Trusted, Now);

        Assert.True(result.Ok);
        Assert.Equal(["pc-7", "pc-8"], result.Value!.DeviceIds);
    }

    [Fact]
    public void Server_side_check_rejects_expired_overlong_future_unknown_key_and_policy_envelopes()
    {
        using var stranger = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var command = Command();
        var policy = new PolicyDocument { Group = "team-a", Version = 1, Settings = new NetSteer.Core.Configuration.NetSteerConfig() };

        Assert.Equal(VerifyFailure.Expired, SignatureVerifier.VerifyIssuedCommand(EnvelopeSigner.Sign(command, _admin), Trusted, command.ExpiresAt).Failure);
        Assert.Equal(VerifyFailure.LifetimeTooLong, SignatureVerifier.VerifyIssuedCommand(EnvelopeSigner.Sign(Command(lifetime: TimeSpan.FromDays(2)), _admin), Trusted, Now).Failure);
        Assert.Equal(VerifyFailure.NotYetValid, SignatureVerifier.VerifyIssuedCommand(EnvelopeSigner.Sign(Command(issued: Now.AddMinutes(30)), _admin), Trusted, Now).Failure);
        Assert.Equal(VerifyFailure.UnknownKey, SignatureVerifier.VerifyIssuedCommand(EnvelopeSigner.Sign(command, stranger), Trusted, Now).Failure);
        Assert.Equal(VerifyFailure.WrongType, SignatureVerifier.VerifyIssuedCommand(EnvelopeSigner.Sign(policy, _admin), Trusted, Now).Failure);
    }

    [Fact]
    public void Valid_command_for_this_pc_is_accepted()
    {
        Assert.Equal(VerifyFailure.None, Verify(Command()));
    }

    [Fact]
    public void Command_at_exact_expiry_is_rejected()
    {
        var command = Command();

        Assert.Equal(VerifyFailure.Expired, Verify(command, now: command.ExpiresAt));
        Assert.Equal(VerifyFailure.None, Verify(command, now: command.ExpiresAt.AddTicks(-1)));
    }

    [Fact]
    public void Command_for_other_pcs_is_rejected()
    {
        Assert.Equal(VerifyFailure.NotTargeted, Verify(Command(null, null, "pc-2", "pc-3")));
    }

    [Fact]
    public void Command_with_overlong_lifetime_or_future_issue_time_is_rejected()
    {
        Assert.Equal(VerifyFailure.LifetimeTooLong, Verify(Command(lifetime: TimeSpan.FromDays(2))));
        Assert.Equal(VerifyFailure.NotYetValid, Verify(Command(issued: Now.AddMinutes(30))));
    }

    [Fact]
    public void Command_already_executed_is_rejected()
    {
        var command = Command();

        Assert.Equal(VerifyFailure.Replayed, Verify(command, executed: new HashSet<Guid> { command.Id }));
    }

    [Fact]
    public void Policy_envelope_is_not_accepted_as_command()
    {
        var policy = new PolicyDocument { Group = "team-a", Version = 1, Settings = new NetSteer.Core.Configuration.NetSteerConfig() };

        var failure = SignatureVerifier.VerifyCommand(EnvelopeSigner.Sign(policy, _admin), Trusted, "team-a", "pc-1", Now, new HashSet<Guid>()).Failure;

        Assert.Equal(VerifyFailure.WrongType, failure);
    }
}
