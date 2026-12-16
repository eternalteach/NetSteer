using System.Globalization;
using System.Net;
using NetSteer.Core.Addressing;
using NetSteer.Core.Configuration;

namespace NetSteer.App.Core;

/// <summary>규칙 화면이 보여 주는 경고. A와 B는 규칙 이름.</summary>
public sealed record RuleConflict(string A, string B, string Message);

/// <summary>규칙 화면의 입력 검사와 충돌 경고(설계 "화면 3. 규칙").</summary>
public static class RuleChecks
{
    /// <summary>대상 하나의 입력 오류. 문제가 없으면 null.</summary>
    public static string? CheckTarget(RuleType type, string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        var target = text.Trim();
        if (target.Length == 0)
        {
            return "비어 있습니다.";
        }

        if (type == RuleType.App)
        {
            return RuleTargets.IsAppPath(target) ? null : $"'{target}'은 실행 파일의 전체 경로가 아닙니다(예: C:\\Program Files\\App\\app.exe).";
        }

        if (target.StartsWith(RuleTargets.DomainPrefix, StringComparison.OrdinalIgnoreCase))
        {
            var domain = target[RuleTargets.DomainPrefix.Length..].Trim().ToLowerInvariant();
            return domain == "." ? "모든 도메인('.')은 쓸 수 없습니다."
                : RuleTargets.IsDomain(domain) ? null : $"'{domain}'은 도메인 이름이 아닙니다.";
        }

        if (IpPrefix.TryParse(target, out _))
        {
            return null;
        }

        var slash = target.IndexOf('/', StringComparison.Ordinal);
        if (slash > 0 && IPAddress.TryParse(target.AsSpan(0, slash), out var address)
            && int.TryParse(target.AsSpan(slash + 1), NumberStyles.None, CultureInfo.InvariantCulture, out var length)
            && length <= (address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? 32 : 128))
        {
            return $"'{target}'은 호스트 비트가 켜져 있습니다. 대역의 첫 주소로 쓰세요: {NetworkOf(address, length)}";
        }

        return $"'{target}'은 CIDR 대역(예: 10.30.0.0/16)이나 domain:이름이 아닙니다.";
    }

    /// <summary>
    /// 켜진 규칙 사이의 충돌: 다른 망으로 보내는 두 대역 규칙이 겹치는 경우, 그리고 앱 규칙이 보내는 망과
    /// 대역 규칙이 보내는 망이 달라 앱이 그 대역에 연결할 때 앱 규칙이 이기는 경우(예외 대역에 넣으면 풀린다).
    /// </summary>
    public static IReadOnlyList<RuleConflict> Conflicts(IReadOnlyList<Rule> rules)
    {
        ArgumentNullException.ThrowIfNull(rules);
        var enabled = rules.Where(r => r.Enabled).ToList();
        var conflicts = new List<RuleConflict>();
        var destinations = enabled.Where(r => r.Type == RuleType.Destination).Select(r => (Rule: r, Prefixes: RuleTargets.Of(r).Prefixes)).ToList();

        for (var i = 0; i < destinations.Count; i++)
        {
            for (var j = i + 1; j < destinations.Count; j++)
            {
                var (a, pa) = destinations[i];
                var (b, pb) = destinations[j];
                if (Same(a, b))
                {
                    continue;
                }

                foreach (var x in pa)
                {
                    foreach (var y in pb.Where(x.Overlaps))
                    {
                        var narrow = x.Length >= y.Length ? (a.Name, x) : (b.Name, y);
                        conflicts.Add(new RuleConflict(a.Name, b.Name, $"{x}({a.Name})와 {y}({b.Name})가 겹칩니다. 겹치는 곳은 더 좁은 {narrow.Item2}({narrow.Item1})를 따릅니다."));
                    }
                }
            }
        }

        foreach (var app in enabled.Where(r => r.Type == RuleType.App))
        {
            foreach (var (dest, prefixes) in destinations.Where(d => !Same(d.Rule, app)))
            {
                foreach (var prefix in prefixes.Where(p => !app.Except.Any(e => e.Contains(p))))
                {
                    conflicts.Add(new RuleConflict(app.Name, dest.Name, $"앱 규칙 '{app.Name}'의 앱이 {prefix}에 연결하면 '{dest.Name}' 대신 앱 규칙을 따릅니다. 그 대역을 앱 규칙의 예외 대역에 넣으면 '{dest.Name}'을 따릅니다."));
                }
            }
        }

        return conflicts;
    }

    /// <summary>저장 전 규칙 하나의 오류. 없으면 빈 목록.</summary>
    public static IReadOnlyList<string> CheckRule(Rule rule, IEnumerable<string> networkIds)
    {
        ArgumentNullException.ThrowIfNull(rule);
        var ids = networkIds.ToHashSet(StringComparer.Ordinal);
        var errors = new List<string>();
        if (string.IsNullOrWhiteSpace(rule.Name))
        {
            errors.Add("이름을 넣어 주세요.");
        }

        if (!ids.Contains(rule.Use))
        {
            errors.Add($"보낼 네트워크 '{rule.Use}'가 없습니다.");
        }

        if (rule.Fallback is { } fallback && !ids.Contains(fallback))
        {
            errors.Add($"대체 네트워크 '{fallback}'가 없습니다.");
        }

        if (rule.Targets.Count == 0)
        {
            errors.Add("대상을 하나 이상 넣어 주세요.");
        }

        errors.AddRange(rule.Targets.Select(t => CheckTarget(rule.Type, t)).OfType<string>());
        return errors;
    }

    private static bool Same(Rule a, Rule b) => a.Action == b.Action && string.Equals(a.Use, b.Use, StringComparison.Ordinal);

    private static IpPrefix NetworkOf(IPAddress address, int length)
    {
        var bytes = address.GetAddressBytes();
        for (var bit = length; bit < bytes.Length * 8; bit++)
        {
            bytes[bit / 8] &= (byte)~(0x80 >> (bit % 8));
        }

        return IpPrefix.Parse($"{new IPAddress(bytes)}/{length.ToString(CultureInfo.InvariantCulture)}");
    }
}

/// <summary>규칙 화면.</summary>
public sealed class RulesViewModel(SettingsDraft draft) : ObservableObject
{
    private string? _message;

    public IReadOnlyList<RuleRow> Rows => draft.Rules;

    public IReadOnlyList<RuleConflict> Conflicts => RuleChecks.Conflicts(draft.Combined.Rules);

    public bool CanAdd => draft.CanAddRules;

    public string? Message
    {
        get => _message;
        private set => Set(ref _message, value);
    }

    /// <summary>편집 폼의 [저장]. 오류가 있으면 사본을 바꾸지 않고 false.</summary>
    public bool Save(Rule rule, string? originalName)
    {
        ArgumentNullException.ThrowIfNull(rule);
        var errors = RuleChecks.CheckRule(rule, draft.Combined.Networks.Select(n => n.Id));
        var refused = errors.Count == 0 ? draft.SaveRule(rule, originalName) : null;
        Message = errors.Count > 0 ? string.Join("\n", errors) : refused;
        if (Message is null)
        {
            Raise(nameof(Rows));
            Raise(nameof(Conflicts));
        }

        return Message is null;
    }

    public bool Remove(string name)
    {
        Message = draft.RemoveRule(name);
        Raise(nameof(Rows));
        Raise(nameof(Conflicts));
        return Message is null;
    }
}
