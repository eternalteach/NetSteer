using NetSteer.Core.Addressing;

namespace NetSteer.Core.Configuration;

/// <summary>정책 층의 잠금 설정.</summary>
public sealed record PolicyLocks
{
    public bool AllowLocalRules { get; init; }

    public bool AllowPause { get; init; }

    public bool AllowUnmanage { get; init; }
}

/// <summary>정책 네트워크를 이 PC의 어댑터(GUID 또는 MAC)에 고정.</summary>
public sealed record AdapterBinding(string NetworkId, string Adapter);

/// <summary>관리 모드 PC에서 사용자가 더한 로컬 층.</summary>
public sealed record LocalLayer
{
    public IReadOnlyList<Rule> Rules { get; init; } = [];

    public IReadOnlyList<AdapterBinding> AdapterBindings { get; init; } = [];
}

public sealed record MergeResult(NetSteerConfig Config, IReadOnlySet<string> LockedRules, IReadOnlyList<Issue> Warnings);

/// <summary>정책 층 위에 로컬 층을 얹는다. 정책이 이기고, 정책에서 온 규칙은 잠긴다(설계 "정책 층과 로컬 층").</summary>
public static class LayerMerger
{
    public static MergeResult Merge(NetSteerConfig policy, PolicyLocks locks, LocalLayer local)
    {
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(locks);
        ArgumentNullException.ThrowIfNull(local);
        var warnings = new List<Issue>();
        var locked = policy.Rules.Select(r => r.Name).ToHashSet(StringComparer.Ordinal);

        if (!locks.AllowLocalRules)
        {
            if (local.Rules.Count > 0 || local.AdapterBindings.Count > 0)
            {
                warnings.Add(Issue.Warning(IssueCode.LocalRulesNotAllowed, "로컬 규칙", "정책이 로컬 규칙을 허용하지 않아 이 PC에서 더한 규칙을 쓰지 않습니다."));
            }

            return new MergeResult(policy, locked, warnings);
        }

        var policyTargets = policy.Rules.Select(RuleTargets.Of).ToList();
        var rules = policy.Rules.ToList();
        foreach (var rule in local.Rules)
        {
            if (locked.Contains(rule.Name) || policyTargets.Any(p => Overlaps(p, RuleTargets.Of(rule))))
            {
                warnings.Add(Issue.Warning(IssueCode.LocalRuleOverridden, rule.Name, "정책 규칙과 같은 대상을 다뤄 이 로컬 규칙은 쓰지 않습니다."));
                continue;
            }

            if (rule.AllowOutsideVpn)
            {
                warnings.Add(Issue.Warning(IssueCode.InvalidValue, rule.Name, "VPN 밖 허용은 정책에서만 켤 수 있어 이 로컬 규칙에서는 껐습니다."));
            }

            rules.Add(rule with { AllowOutsideVpn = false });
        }

        var networks = policy.Networks.Select(n => Bind(n, local.AdapterBindings)).ToList();
        return new MergeResult(policy with { Networks = networks, Rules = rules }, locked, warnings);
    }

    private static NetworkProfile Bind(NetworkProfile network, IReadOnlyList<AdapterBinding> bindings)
    {
        var binding = bindings.LastOrDefault(b => b.NetworkId == network.Id);
        if (binding is null)
        {
            return network;
        }

        var match = Guid.TryParse(binding.Adapter, out _)
            ? network.Match with { AdapterId = binding.Adapter }
            : network.Match with { AdapterMac = binding.Adapter };
        return network with { Match = match };
    }

    private static bool Overlaps(RuleTargets policy, RuleTargets local) =>
        policy.Prefixes.Any(p => local.Prefixes.Any(p.Overlaps))
        || policy.Domains.Any(d => local.Domains.Contains(d, StringComparer.OrdinalIgnoreCase))
        || policy.Apps.Any(a => local.Apps.Contains(a, StringComparer.OrdinalIgnoreCase));
}
