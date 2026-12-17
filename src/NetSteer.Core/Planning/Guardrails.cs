using NetSteer.Core.Addressing;
using NetSteer.Core.Host;

namespace NetSteer.Core.Planning;

/// <summary>
/// PC가 지키는 금지 규칙(설계 "보안 설계"). 정책, 로컬 설정, 원격 명령 어디서 왔든 계획에 하나라도 걸리면
/// 서비스는 적용을 거부하고 이유를 기록한다.
/// </summary>
public static class Guardrails
{
    public static IReadOnlyList<Issue> Check(DesiredState desired, HostSnapshot host, ProtectedList protectedList, Func<string, string>? expandPath = null)
    {
        ArgumentNullException.ThrowIfNull(desired);
        ArgumentNullException.ThrowIfNull(host);
        ArgumentNullException.ThrowIfNull(protectedList);
        var expand = expandPath ?? Environment.ExpandEnvironmentVariables;
        var issues = new List<Issue>();
        var vpnAdapters = host.Adapters.Where(a => a.Kind == AdapterKind.Vpn).Select(a => a.Id).ToHashSet();

        foreach (var nrpt in desired.Nrpt)
        {
            var ns = nrpt.Namespace.TrimStart('.');
            if (ns.Length == 0)
            {
                issues.Add(Refuse(IssueCode.CatchAllNrpt, nrpt.Rule, "모든 도메인의 DNS 서버를 바꾸는 규칙은 만들 수 없습니다."));
            }
            else if (protectedList.Domains.FirstOrDefault(p => DomainsOverlap(ns, p)) is { } hit)
            {
                issues.Add(Refuse(IssueCode.ProtectedTarget, nrpt.Rule, $"'{nrpt.Namespace}' 규칙이 보호 도메인 '{hit}'의 DNS를 바꿉니다."));
            }
        }

        foreach (var metric in desired.Metrics.Where(m => vpnAdapters.Contains(m.AdapterId)))
        {
            issues.Add(Refuse(IssueCode.VpnAdapterChange, "대표망", "VPN 어댑터의 메트릭은 바꾸지 않습니다."));
        }

        foreach (var route in desired.Routes)
        {
            if (vpnAdapters.Contains(route.AdapterId))
            {
                issues.Add(Refuse(IssueCode.VpnAdapterChange, route.Rule, "VPN 어댑터에 경로를 넣지 않습니다."));
            }

            if (route.Destination.IsDefault)
            {
                issues.Add(Refuse(IssueCode.NoDefaultRoute, route.Rule, "기본 경로는 대표망으로만 정합니다."));
            }
        }

        foreach (var fw in desired.Firewall)
        {
            if (fw.AppPath is not null && protectedList.Apps.FirstOrDefault(p => SamePath(expand(p), expand(fw.AppPath))) is { } app)
            {
                issues.Add(Refuse(IssueCode.ProtectedTarget, fw.Rule, $"보호 프로그램 '{app}'의 통신은 막을 수 없습니다."));
            }

            if (fw.RemotePrefixes.Any(p => p.IsDefault))
            {
                issues.Add(Refuse(IssueCode.NoDefaultRoute, fw.Rule, "모든 목적지를 막는 규칙은 기본 경로를 없애므로 만들 수 없습니다."));
            }

            var protectedAddress = fw.RemotePrefixes.Any(p =>
                host.Vpn.ServerAddresses.Any(p.Contains) || protectedList.Prefixes.Any(p.Overlaps));
            if (fw.AppPath is null && protectedAddress)
            {
                issues.Add(Refuse(IssueCode.ProtectedTarget, fw.Rule, "VPN 서버나 보호 대역으로 가는 통신은 막을 수 없습니다."));
            }
        }

        return issues;
    }

    private static Issue Refuse(IssueCode code, string subject, string message) => Issue.Error(code, subject, message);

    /// <summary>같은 도메인이거나, 한쪽이 다른 쪽의 상위 도메인이면 겹친다.</summary>
    private static bool DomainsOverlap(string a, string b)
    {
        b = b.TrimStart('.');
        return string.Equals(a, b, StringComparison.OrdinalIgnoreCase)
            || a.EndsWith("." + b, StringComparison.OrdinalIgnoreCase)
            || b.EndsWith("." + a, StringComparison.OrdinalIgnoreCase);
    }

    private static bool SamePath(string pattern, string path) => Wildcard.IsMatch(pattern, path);
}
