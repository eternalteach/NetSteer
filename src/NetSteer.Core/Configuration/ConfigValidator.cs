namespace NetSteer.Core.Configuration;

/// <summary>설정 안의 모순(없는 망 id, 잘못된 대상 등)을 찾는다. Windows 상태는 보지 않는다.</summary>
public static class ConfigValidator
{
    public static IReadOnlyList<Issue> Validate(NetSteerConfig config)
    {
        ArgumentNullException.ThrowIfNull(config);
        var issues = new List<Issue>();
        var ids = new HashSet<string>(StringComparer.Ordinal);

        foreach (var network in config.Networks)
        {
            if (!ids.Add(network.Id))
            {
                issues.Add(Issue.Error(IssueCode.DuplicateId, network.Id, $"네트워크 id '{network.Id}'가 두 번 이상 쓰였습니다."));
            }
        }

        foreach (var rule in config.Rules)
        {
            RequireNetwork(rule.Name, rule.Use);
            if (rule.Fallback is not null)
            {
                RequireNetwork(rule.Name, rule.Fallback);
            }

            var targets = RuleTargets.Of(rule);
            foreach (var bad in targets.Invalid)
            {
                issues.Add(Issue.Error(IssueCode.InvalidTarget, rule.Name, $"'{bad}'은 이 규칙의 대상으로 쓸 수 없습니다."));
            }

            if (rule.Targets.Count == 0)
            {
                issues.Add(Issue.Error(IssueCode.InvalidTarget, rule.Name, "대상이 없습니다."));
            }

            if (rule.DomainRoutes is { MaxRoutes: < 1 or > 256 })
            {
                issues.Add(Issue.Error(IssueCode.InvalidValue, rule.Name, "도메인 경로 상한은 1~256이어야 합니다."));
            }
        }

        foreach (var id in config.Primary.Order)
        {
            RequireNetwork("대표망", id);
        }

        if (config.Primary.Failures < 1)
        {
            issues.Add(Issue.Error(IssueCode.InvalidValue, "대표망", "실패 횟수는 1 이상이어야 합니다."));
        }

        if (config.Options.ConfirmSeconds is < 5 or > 600)
        {
            issues.Add(Issue.Error(IssueCode.InvalidValue, "옵션", "확인 대기 시간은 5~600초여야 합니다."));
        }

        return issues;

        void RequireNetwork(string subject, string id)
        {
            if (!ids.Contains(id))
            {
                issues.Add(Issue.Error(IssueCode.UnknownNetwork, subject, $"네트워크 '{id}'가 없습니다."));
            }
        }
    }
}
