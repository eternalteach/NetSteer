using NetSteer.Contracts.Agent;
using NetSteer.Contracts.Signing;
using NetSteer.Core.Planning;

namespace NetSteer.Service.Agent;

/// <summary>
/// 회사 서버가 체크인 응답으로 내려준 정책 봉투를 서비스의 정책 확인(<see cref="PolicyFetcher"/>)에 내준다.
/// 서버가 준 것도 여기서 다시 서명·그룹·버전을 확인한다. 받은 것이 없으면 저장해 둔 정책을 다시 내줘 그대로 쓰게 한다.
/// </summary>
public sealed class ServerPolicySource(PolicyStore store) : IPolicySource
{
    private volatile string? _delivered;

    public void Deliver(string envelopeJson) => _delivered = envelopeJson ?? throw new ArgumentNullException(nameof(envelopeJson));

    public Task<string> ReadAsync(CancellationToken cancellationToken) =>
        Task.FromResult(_delivered ?? store.LoadEnvelopeJson() ?? throw new InvalidOperationException("회사 서버에서 아직 정책을 받지 못했습니다."));
}

/// <summary><see cref="ServiceLoop"/>를 에이전트에 잇는다.</summary>
public sealed class ServiceAgentHost(ServiceLoop loop, ServerPolicySource policies, Diagnostics diagnostics) : IAgentHost
{
    private static readonly HashSet<string> QuietPolicyResults = [nameof(PolicyFetchOutcome.Updated), nameof(PolicyFetchOutcome.Unchanged)];

    public string? Group => loop.Policy?.Group;

    public TrustedKeys Keys => loop.PolicyKeys;

    public AgentSnapshot Snapshot()
    {
        var last = loop.Engine.LastResult;
        var plan = last?.Plan;
        var errors = new List<string>();
        if (loop.Policy?.LastResult is { } policyResult && !QuietPolicyResults.Contains(policyResult))
        {
            errors.Add($"정책: {policyResult}");
        }

        if (last is { Outcome: CycleOutcome.RolledBack or CycleOutcome.Refused })
        {
            errors.Add($"적용 {last.Outcome}: {last.Reason}");
        }

        errors.AddRange(loop.Settings.Warnings.Select(w => $"{w.Subject}: {w.Message}"));
        return new AgentSnapshot
        {
            PolicyVersion = loop.Policy?.Version ?? 0,
            PrimaryNetworkId = plan?.PrimaryNetworkId,
            PrimaryManagedByVpn = plan?.PrimaryManagedByVpn ?? false,

            // 설계 "보안": 어댑터는 종류와 일치한 망 id만. 원래 Wi-Fi 이름, IP, MAC, 설명은 보내지 않는다.
            Adapters = plan is null ? [] : [.. plan.Matches.Select(m => new AdapterReport(m.Adapter.Kind, m.NetworkId, m.Adapter.IsUp, m.Strong))],
            Rules = plan is null ? [] : [.. plan.Rules.Select(Report)],
            Errors = errors,
        };
    }

    public void PolicyDelivered(SignedEnvelope envelope)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        policies.Deliver(envelope.ToJson());
        loop.RequestPolicyRefresh();
    }

    public async Task<CommandOutcome> ReapplyAsync(CancellationToken cancellationToken)
    {
        var result = await loop.ReapplyAsync(cancellationToken).ConfigureAwait(false);
        return new CommandOutcome(result.Outcome is CycleOutcome.Committed or CycleOutcome.NoChange, $"{result.Outcome}{(result.Reason is null ? "" : $": {result.Reason}")}");
    }

    public async Task<CommandOutcome> ResetToDefaultsAsync(CancellationToken cancellationToken)
    {
        var errors = await loop.Engine.ResetToDefaultsAsync(cancellationToken).ConfigureAwait(false);
        return errors.Count == 0 ? new CommandOutcome(true, "기본값으로 복원함") : new CommandOutcome(false, string.Join("; ", errors));
    }

    public IReadOnlyList<DiagnosticResult> Diagnose() => diagnostics.Run();

    private static RuleReport Report(RuleStatus rule) => new(rule.Rule, rule.State, rule.NetworkId, rule.Reason);
}
