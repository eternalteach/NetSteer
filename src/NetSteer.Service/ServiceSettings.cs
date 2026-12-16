using NetSteer.Contracts.Signing;
using NetSteer.Core;
using NetSteer.Core.Addressing;
using NetSteer.Core.Configuration;
using NetSteer.Core.Planning;

namespace NetSteer.Service;

/// <summary>서비스가 실제로 쓰는 설정: 합친 설정, 보호 목록, 잠긴 규칙, 일시 중지 허용 여부, 경고.</summary>
public sealed record EffectiveSettings(
    NetSteerConfig Config,
    ProtectedList Protected,
    IReadOnlySet<string> LockedRules,
    bool PauseAllowed,
    IReadOnlyList<Issue> Warnings);

public static class ServiceSettings
{
    /// <summary>
    /// 단독 모드는 PC 설정을 그대로 쓴다. 관리 모드는 확인된 정책 위에 로컬 층을 얹고(정책이 이김),
    /// 정책은 보호 목록을 늘리기만 한다. 정책이 아직 없으면 아무 규칙도 적용하지 않는다.
    /// </summary>
    public static EffectiveSettings Compute(NetSteerConfig pc, LocalLayer local, ProtectedList installed, PolicyDocument? policy)
    {
        ArgumentNullException.ThrowIfNull(pc);
        ArgumentNullException.ThrowIfNull(local);
        ArgumentNullException.ThrowIfNull(installed);
        var empty = new HashSet<string>(StringComparer.Ordinal);
        if (pc.Management?.Mode is not ManagementMode.Managed)
        {
            return new EffectiveSettings(pc, installed, empty, PauseAllowed: true, []);
        }

        if (policy is null)
        {
            var warning = Issue.Warning(IssueCode.PolicyNotReceived, "정책", "확인된 정책을 아직 받지 못해 아무 규칙도 적용하지 않습니다.");
            return new EffectiveSettings(new NetSteerConfig { Management = pc.Management }, installed, empty, PauseAllowed: false, [warning]);
        }

        var merged = LayerMerger.Merge(policy.Settings with { Management = pc.Management }, policy.Locks, local);
        var warnings = merged.Warnings.ToList();
        var prefixes = new List<IpPrefix>();
        foreach (var text in policy.Protected.Prefixes)
        {
            if (IpPrefix.TryParse(text, out var prefix))
            {
                prefixes.Add(prefix);
            }
            else
            {
                warnings.Add(Issue.Warning(IssueCode.InvalidValue, "보호 목록", $"정책의 보호 대역 \"{text}\"를 읽을 수 없어 건너뜁니다."));
            }
        }

        var protectedList = installed.Add(new ProtectedList
        {
            Apps = policy.Protected.Apps,
            Domains = policy.Protected.Domains,
            Prefixes = prefixes,
        });
        return new EffectiveSettings(merged.Config, protectedList, merged.LockedRules, policy.Locks.AllowPause, warnings);
    }
}
