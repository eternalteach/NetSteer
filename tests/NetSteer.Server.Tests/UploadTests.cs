using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;
using NetSteer.Contracts.Signing;
using NetSteer.Core.Configuration;
using NetSteer.Server.Admin;
using NetSteer.Server.Data;
using NetSteer.Server.Tests.Support;

namespace NetSteer.Server.Tests;

/// <summary>서버는 서명하지 않고, 관리자 PC가 서명해 올린 정책과 명령을 확인만 한다.</summary>
public sealed class UploadTests : IAsyncLifetime
{
    private readonly ECDsa _key1 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly ECDsa _key2 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private ServerFixture _server = null!;

    public async Task InitializeAsync()
    {
        _server = await ServerFixture.StartAsync();
        await _server.GroupAsync();
        await _server.GroupAsync("team-b");
        await _server.KeyAsync(_key1);
        await _server.KeyAsync(_key2, "관리자 PC 2");
    }

    public async Task DisposeAsync()
    {
        await _server.DisposeAsync();
        _key1.Dispose();
        _key2.Dispose();
    }

    private Task<PolicyDraft> PrepareAsync(string group = Flows.Group) =>
        _server.WithAsync<PolicyReleaseService, PolicyDraft>(p => p.PrepareAsync(group, Flows.Settings(), new PolicyLocks { AllowPause = true }, new ProtectedAdditions(), Flows.Admin));

    private Task<PolicyRelease> UploadAsync(string json, string group = Flows.Group) =>
        _server.WithAsync<PolicyReleaseService, PolicyRelease>(p => p.UploadAsync(group, json, Flows.Admin));

    [Fact]
    public async Task Prepare_sets_the_next_version_and_the_group()
    {
        var first = await PrepareAsync();
        await UploadAsync(EnvelopeSigner.Sign(SigningRequests.ReadPolicy(first.PayloadJson), _key1).ToJson());
        var second = await PrepareAsync();

        var document = SigningRequests.ReadPolicy(second.PayloadJson);
        Assert.Equal(1, first.Version);
        Assert.Equal(2, document.Version);
        Assert.Equal("team-a", document.Group);
        Assert.True(document.Locks.AllowPause);
    }

    [Fact]
    public async Task Prepare_refuses_settings_with_errors()
    {
        var broken = Flows.Settings() with { Rules = [new Rule { Name = "없는 망", Targets = ["10.1.0.0/16"], Use = "nowhere" }] };

        var ex = await Assert.ThrowsAsync<RejectedException>(() =>
            _server.WithAsync<PolicyReleaseService, PolicyDraft>(p => p.PrepareAsync(Flows.Group, broken, new PolicyLocks(), new ProtectedAdditions(), Flows.Admin)));

        Assert.NotEmpty(ex.Details);
    }

    [Fact]
    public async Task Upload_signed_by_the_admin_pc_tool_flow_is_accepted_without_the_server_signing()
    {
        var draft = await PrepareAsync();
        var envelope = EnvelopeSigner.Sign(SigningRequests.ReadPolicy(draft.PayloadJson), _key2);

        var release = await UploadAsync(envelope.ToJson());

        Assert.Equal(envelope.ToJson(), release.EnvelopeJson);
        Assert.Equal(TrustedKey.FromPublicKey(_key2).KeyId, release.KeyId);
        Assert.Null(await _server.DbAsync(db => db.PolicyDrafts.SingleOrDefaultAsync()));
    }

    [Fact]
    public async Task Upload_differing_from_the_prepared_content_is_refused_and_audited()
    {
        var draft = await PrepareAsync();
        var changed = SigningRequests.ReadPolicy(draft.PayloadJson) with { Locks = new PolicyLocks { AllowUnmanage = true } };

        var ex = await Assert.ThrowsAsync<RejectedException>(() => UploadAsync(EnvelopeSigner.Sign(changed, _key1).ToJson()));

        Assert.Contains("배포 준비", ex.Message, StringComparison.Ordinal);
        Assert.Equal(0, await _server.DbAsync(db => db.PolicyReleases.CountAsync()));
        Assert.Contains(await _server.DbAsync(db => db.Audit.Select(a => a.Action).ToListAsync()), a => a == AuditActions.PolicyRejected);
    }

    [Fact]
    public async Task Upload_with_unknown_or_revoked_key_tampered_payload_or_other_group_is_refused()
    {
        using var stranger = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var draft = await PrepareAsync();
        var document = SigningRequests.ReadPolicy(draft.PayloadJson);
        var good = EnvelopeSigner.Sign(document, _key1);
        var tampered = good with { Payload = Convert.ToBase64String(Encoding.UTF8.GetBytes(draft.PayloadJson.Replace("사내망", "외부망", StringComparison.Ordinal))) };
        await PrepareAsync("team-b");

        await Assert.ThrowsAsync<RejectedException>(() => UploadAsync(EnvelopeSigner.Sign(document, stranger).ToJson()));
        await Assert.ThrowsAsync<RejectedException>(() => UploadAsync(tampered.ToJson()));
        await Assert.ThrowsAsync<RejectedException>(() => UploadAsync(good.ToJson(), "team-b"));
        await Assert.ThrowsAsync<RejectedException>(() => UploadAsync("{\"not\":\"an envelope\"}"));
        await _server.WithAsync<SigningKeyService>(k => k.RevokeAsync(TrustedKey.FromPublicKey(_key1).KeyId, Flows.Admin));
        await Assert.ThrowsAsync<RejectedException>(() => UploadAsync(good.ToJson()));
    }

    [Fact]
    public async Task Replaying_an_old_release_is_refused_as_not_newer()
    {
        var first = await PrepareAsync();
        var v1 = EnvelopeSigner.Sign(SigningRequests.ReadPolicy(first.PayloadJson), _key1).ToJson();
        await UploadAsync(v1);
        await PrepareAsync();

        var ex = await Assert.ThrowsAsync<RejectedException>(() => UploadAsync(v1));

        Assert.Contains("버전", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Last_active_key_cannot_be_revoked_and_rotation_policy_lists_the_revoked_key()
    {
        var first = await PrepareAsync();
        await UploadAsync(EnvelopeSigner.Sign(SigningRequests.ReadPolicy(first.PayloadJson), _key1).ToJson());
        var lost = TrustedKey.FromPublicKey(_key1).KeyId;

        await _server.WithAsync<SigningKeyService>(k => k.RevokeAsync(lost, Flows.Admin));
        await Assert.ThrowsAsync<RejectedException>(() => _server.WithAsync<SigningKeyService>(k => k.RevokeAsync(TrustedKey.FromPublicKey(_key2).KeyId, Flows.Admin)));
        var rotation = await _server.WithAsync<PolicyReleaseService, PolicyDraft>(p => p.PrepareKeyRotationAsync(Flows.Group, Flows.Admin));
        var document = SigningRequests.ReadPolicy(rotation.PayloadJson);
        var release = await UploadAsync(EnvelopeSigner.Sign(document, _key2).ToJson());

        Assert.Equal([lost], document.RevokedKeyIds);
        Assert.Equal(2, release.Version);
        Assert.Equal(ConfigSerializer.Serialize(Flows.Settings()), ConfigSerializer.Serialize(document.Settings));
    }

    [Fact]
    public async Task Key_must_be_a_p256_public_key_and_registered_once()
    {
        using var rsa = RSA.Create();

        await Assert.ThrowsAsync<RejectedException>(() => _server.WithAsync<SigningKeyService>(k => k.AddAsync("rsa", Convert.ToBase64String(rsa.ExportSubjectPublicKeyInfo()), Flows.Admin)));
        await Assert.ThrowsAsync<RejectedException>(() => _server.WithAsync<SigningKeyService>(k => k.AddAsync("again", TrustedKey.FromPublicKey(_key1).PublicKeySpki, Flows.Admin)));
        await Assert.ThrowsAsync<RejectedException>(() => _server.WithAsync<SigningKeyService>(k => k.AddAsync("junk", "not base64!", Flows.Admin)));
    }

    [Fact]
    public async Task Command_for_pcs_outside_the_group_expired_too_long_or_repeated_is_refused()
    {
        using var inA = new FakeAgent("A");
        using var inB = new FakeAgent("B");
        await _server.EnrollAsync(inA);
        await _server.EnrollAsync(inB, await _server.TokenAsync("team-b"));
        var now = _server.Time.Now;
        RemoteCommand Make(params FakeAgent[] agents) => SigningRequests.CreateCommand(CommandKind.ResetToDefaults, "team-a", [.. agents.Select(a => a.DeviceId.ToString("D"))], now, TimeSpan.FromMinutes(10));
        Task Upload(RemoteCommand c, ECDsa? key = null) => _server.WithAsync<CommandService>(s => s.UploadAsync(EnvelopeSigner.Sign(c, key ?? _key1).ToJson(), Flows.Admin));

        await Assert.ThrowsAsync<RejectedException>(() => Upload(Make(inA, inB)));
        var expired = Make(inA) with { IssuedAt = now.AddMinutes(-20), ExpiresAt = now.AddMinutes(-10) };
        await Assert.ThrowsAsync<RejectedException>(() => Upload(expired));
        await Assert.ThrowsAsync<RejectedException>(() => Upload(Make(inA) with { ExpiresAt = now.AddHours(25) }));
        var ok = Make(inA);
        await Upload(ok);
        await Assert.ThrowsAsync<RejectedException>(() => Upload(ok));

        Assert.Equal(1, await _server.DbAsync(db => db.Commands.CountAsync()));
        Assert.Equal(4, await _server.DbAsync(db => db.Audit.CountAsync(a => a.Action == AuditActions.CommandRejected)));
    }

    [Fact]
    public async Task Policy_envelope_cannot_be_uploaded_as_a_command()
    {
        var draft = await PrepareAsync();
        var policy = EnvelopeSigner.Sign(SigningRequests.ReadPolicy(draft.PayloadJson), _key1).ToJson();

        await Assert.ThrowsAsync<RejectedException>(() => _server.WithAsync<CommandService>(c => c.UploadAsync(policy, Flows.Admin)));
    }

    /// <summary>설계: 서버에는 정책 서명용 개인 키가 없고 서명 코드도 없다. 서버 어셈블리의 IL에서 서명 호출을 찾는다.</summary>
    [Fact]
    public void Server_assembly_never_calls_policy_or_data_signing()
    {
        var forbidden = new[]
        {
            (typeof(EnvelopeSigner), nameof(EnvelopeSigner.Sign)),
            (typeof(EnvelopeSigner), nameof(EnvelopeSigner.SignBytes)),
            (typeof(AsymmetricAlgorithm), "SignData"),
            (typeof(ECDsa), nameof(ECDsa.SignData)),
            (typeof(ECDsa), nameof(ECDsa.SignHash)),
        };
        var assembly = typeof(PolicyReleaseService).Assembly;
        var calls = new List<string>();
        foreach (var type in assembly.GetTypes())
        {
            foreach (var method in type.GetMethods(BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance | BindingFlags.Static | BindingFlags.DeclaredOnly)
                .Cast<MethodBase>().Concat(type.GetConstructors(BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance | BindingFlags.Static)))
            {
                calls.AddRange(CalledMethods(method).Select(m => $"{m.DeclaringType?.FullName}.{m.Name}"));
            }
        }

        Assert.Contains(calls, c => c == "NetSteer.Contracts.Signing.SignatureVerifier.VerifyPolicy");
        foreach (var (type, name) in forbidden)
        {
            Assert.DoesNotContain($"{type.FullName}.{name}", calls);
        }
    }

    private static IEnumerable<MethodBase> CalledMethods(MethodBase method)
    {
        var il = method.GetMethodBody()?.GetILAsByteArray();
        if (il is null)
        {
            yield break;
        }

        for (var i = 0; i < il.Length - 4; i++)
        {
            // call(0x28), callvirt(0x6F), newobj(0x73), ldftn(0xFE 0x06) 뒤의 메서드 토큰(0x06, 0x0A, 0x2B)
            if (il[i] is 0x28 or 0x6F or 0x73 or 0x06)
            {
                var token = BitConverter.ToInt32(il, i + 1);
                var table = token >> 24;
                if (table is 0x06 or 0x0A or 0x2B)
                {
                    MethodBase? resolved = null;
                    try
                    {
                        resolved = method.Module.ResolveMethod(token, method.DeclaringType?.GetGenericArguments(), method.IsGenericMethod ? method.GetGenericArguments() : null);
                    }
                    catch (ArgumentException)
                    {
                        // IL 바이트를 잘못 끊어 읽은 자리. 건너뛴다.
                    }

                    if (resolved is not null)
                    {
                        yield return resolved;
                    }
                }
            }
        }
    }
}
