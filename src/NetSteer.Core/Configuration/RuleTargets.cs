using System.Text.RegularExpressions;
using NetSteer.Core.Addressing;

namespace NetSteer.Core.Configuration;

/// <summary>규칙의 대상 문자열을 대역, 도메인, 앱 경로로 나눈 결과.</summary>
public sealed partial record RuleTargets(
    IReadOnlyList<IpPrefix> Prefixes,
    IReadOnlyList<string> Domains,
    IReadOnlyList<string> Apps,
    IReadOnlyList<string> Invalid)
{
    public const string DomainPrefix = "domain:";

    public static RuleTargets Of(Rule rule)
    {
        ArgumentNullException.ThrowIfNull(rule);
        var prefixes = new List<IpPrefix>();
        var domains = new List<string>();
        var apps = new List<string>();
        var invalid = new List<string>();

        foreach (var target in rule.Targets)
        {
            if (rule.Type == RuleType.App)
            {
                (IsAppPath(target) ? apps : invalid).Add(target);
            }
            else if (target.StartsWith(DomainPrefix, StringComparison.OrdinalIgnoreCase))
            {
                var domain = target[DomainPrefix.Length..].Trim().ToLowerInvariant();
                (IsDomain(domain) ? domains : invalid).Add(domain.Length == 0 ? target : domain);
            }
            else if (IpPrefix.TryParse(target, out var prefix))
            {
                prefixes.Add(prefix);
            }
            else
            {
                invalid.Add(target);
            }
        }

        return new RuleTargets(prefixes, domains, apps, invalid);
    }

    /// <summary>"corp.local", ".corp.local"(접미사), "."(모든 도메인; 금지 규칙이 거부한다).</summary>
    public static bool IsDomain(string domain) => domain == "." || DomainPattern().IsMatch(domain);

    /// <summary>드라이브 문자로 시작하거나 %환경변수%\로 시작하는 절대 경로.</summary>
    public static bool IsAppPath(string path) => !string.IsNullOrWhiteSpace(path) && AppPathPattern().IsMatch(path);

    [GeneratedRegex(@"^\.?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$", RegexOptions.CultureInvariant)]
    private static partial Regex DomainPattern();

    [GeneratedRegex(@"^([A-Za-z]:\\|%[A-Za-z0-9_()]+%\\)[^<>""|?*]+$", RegexOptions.CultureInvariant)]
    private static partial Regex AppPathPattern();
}
