using NetSteer.Contracts.Agent;
using NetSteer.Core.Addressing;
using NetSteer.Platform;

namespace NetSteer.Service;

/// <summary>
/// 환경 진단(설계 "회사 VPN·보안 프로그램과의 공존"). 회사 정책이 막는 기능을 찾아 알리고 우회하지 않는다.
/// </summary>
public sealed class Diagnostics(PlatformServices platform)
{
    public const string FirewallLocalRules = "방화벽 로컬 규칙 병합";
    public const string LocalNrpt = "로컬 NRPT 사용 가능";
    public const string VpnOutside = "VPN 밖 통신 허용";
    public const string DefaultRoute = "IPv4 기본 경로";

    public IReadOnlyList<DiagnosticResult> Run()
    {
        var host = platform.Host.ReadHost();
        var results = new List<DiagnosticResult>
        {
            platform.Firewall.LocalRulesApply()
                ? new(FirewallLocalRules, true, null)
                : new(FirewallLocalRules, false, "그룹 정책이 로컬 방화벽 규칙을 막습니다. 앱 차단과 \"막음\"은 쓸 수 없습니다."),
            !platform.Nrpt.GroupPolicyNrptPresent()
                ? new(LocalNrpt, true, null)
                : new(LocalNrpt, false, "그룹 정책 NRPT가 있어 도메인 규칙은 회사 정책으로 불가입니다."),
            host.Vpn.BlocksOutside
                ? new(VpnOutside, false, "VPN이 터널 밖 통신을 막습니다. VPN 밖으로 보내는 규칙은 동작하지 않습니다.")
                : new(VpnOutside, true, host.Vpn.TunnelsEverything ? "전체 터널 VPN 연결 중: VPN 밖으로 보내는 규칙은 멈춥니다." : null),
        };

        var hasDefault = platform.Routes.List().Any(r => r.Destination == IpPrefix.DefaultIPv4);
        results.Add(hasDefault ? new(DefaultRoute, true, null) : new(DefaultRoute, false, "IPv4 기본 경로가 없습니다. 인터넷 연결을 확인하세요."));
        return results;
    }
}
