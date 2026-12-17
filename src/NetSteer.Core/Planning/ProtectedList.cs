using NetSteer.Core.Addressing;

namespace NetSteer.Core.Planning;

/// <summary>
/// 어떤 설정이나 정책으로도 막을 수 없는 대상(보안 프로그램, 회사 VPN, Windows 업데이트).
/// 설치 때 MSI로 넣고, 정책으로는 늘리기만 할 수 있다.
/// </summary>
public sealed record ProtectedList
{
    public IReadOnlyList<string> Apps { get; init; } = [];

    public IReadOnlyList<string> Domains { get; init; } = [];

    public IReadOnlyList<IpPrefix> Prefixes { get; init; } = [];

    public static ProtectedList Defaults { get; } = new()
    {
        Apps =
        [
            @"%ProgramFiles%\Windows Defender\MsMpEng.exe",
            @"%ProgramData%\Microsoft\Windows Defender\Platform\*\MsMpEng.exe",
            @"%ProgramFiles%\Windows Defender Advanced Threat Protection\MsSense.exe",
            @"%SystemRoot%\System32\svchost.exe",
        ],
        Domains =
        [
            "windowsupdate.com",
            "update.microsoft.com",
            "delivery.mp.microsoft.com",
            "wdcp.microsoft.com",
            "wd.microsoft.com",
        ],
    };

    /// <summary>목록을 늘리기만 한다(정책이 줄일 수 없다).</summary>
    public ProtectedList Add(ProtectedList more)
    {
        ArgumentNullException.ThrowIfNull(more);
        return new ProtectedList
        {
            Apps = [.. Apps.Concat(more.Apps).Distinct(StringComparer.OrdinalIgnoreCase)],
            Domains = [.. Domains.Concat(more.Domains).Distinct(StringComparer.OrdinalIgnoreCase)],
            Prefixes = [.. Prefixes.Concat(more.Prefixes).Distinct()],
        };
    }
}
