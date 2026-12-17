using System.Security.Cryptography;
using NetSteer.Contracts.Agent;
using NetSteer.Contracts.Signing;
using NetSteer.Core.Configuration;
using NetSteer.Server.Admin;
using NetSteer.Server.Agent;

namespace NetSteer.Server.Tests.Support;

/// <summary>여러 시험이 같이 쓰는 준비 단계.</summary>
public static class Flows
{
    public const string Admin = "admin@corp";
    public const string Group = "team-a";

    public static Task GroupAsync(this ServerFixture server, string id = Group) =>
        server.WithAsync<GroupService>(g => g.CreateAsync(id, "팀 A", null, Admin));

    public static async Task<string> TokenAsync(this ServerFixture server, string group = Group, int uses = 5, TimeSpan? lifetime = null)
    {
        var (token, _) = await server.WithAsync<EnrollmentService, (string, NetSteer.Server.Data.EnrollmentToken)>(
            e => e.CreateTokenAsync(group, lifetime ?? EnrollmentService.DefaultTokenLifetime, uses, Admin));
        return token;
    }

    /// <summary>등록 → 승인 → 인증서 설치까지.</summary>
    public static async Task EnrollAsync(this ServerFixture server, FakeAgent agent, string? token = null, bool pilot = false)
    {
        token ??= await server.TokenAsync();
        var enrolled = await server.AgentAsync<EnrollResponse>("/agent/v1/enroll", agent.Enroll(token));
        agent.DeviceId = enrolled.DeviceId;
        await server.WithAsync<EnrollmentService>(e => e.ApproveAsync(agent.DeviceId, Admin));
        if (pilot)
        {
            await server.WithAsync<EnrollmentService>(e => e.SetPilotAsync(agent.DeviceId, true, Admin));
        }

        var status = await server.AgentAsync<EnrollStatusResponse>("/agent/v1/enroll/status", agent.Status(server.Time.Now));
        agent.Install(status.Certificate!);
    }

    public static async Task<CheckInResponse> CheckInAsync(this ServerFixture server, FakeAgent agent, long policyVersion = 0, params CommandResult[] results) =>
        await server.AgentAsync<CheckInResponse>("/agent/v1/checkin", agent.Report(policyVersion, results), agent.Certificate);

    public static Task KeyAsync(this ServerFixture server, ECDsa key, string name = "관리자 PC 1") =>
        server.WithAsync<SigningKeyService>(k => k.AddAsync(name, TrustedKey.FromPublicKey(key).PublicKeySpki, Admin));

    public static NetSteerConfig Settings(string ruleName = "사내망") => new()
    {
        Networks = [new NetworkProfile { Id = "corp", Name = "사내 유선", Kind = NetworkKind.Wired, Match = new NetworkMatch { IpRange = [NetSteer.Core.Addressing.IpPrefix.Parse("10.0.0.0/8")] } }],
        Rules = [new Rule { Name = ruleName, Type = RuleType.Destination, Targets = ["10.20.0.0/16"], Use = "corp" }],
    };

    /// <summary>[배포 준비] → 관리자 PC에서 서명(시험 키) → 올리기. 관리자 PC가 서명 도구로 하는 일을 흉내 낸다.</summary>
    public static async Task<NetSteer.Server.Data.PolicyRelease> DeployAsync(this ServerFixture server, ECDsa key, string ruleName = "사내망", string group = Group)
    {
        var draft = await server.WithAsync<PolicyReleaseService, NetSteer.Server.Data.PolicyDraft>(
            p => p.PrepareAsync(group, Settings(ruleName), new PolicyLocks(), new ProtectedAdditions(), Admin));
        var envelope = EnvelopeSigner.Sign(SigningRequests.ReadPolicy(draft.PayloadJson), key);
        return await server.WithAsync<PolicyReleaseService, NetSteer.Server.Data.PolicyRelease>(p => p.UploadAsync(group, envelope.ToJson(), Admin));
    }
}
