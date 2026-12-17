using NetSteer.App.Core;
using NetSteer.Contracts.Agent;
using NetSteer.Contracts.Signing;
using NetSteer.Core.Configuration;
using NetSteer.Core.Host;
using NetSteer.Core.Planning;
using NetSteer.Server.Data;

namespace NetSteer.Server.Web;

public sealed record Choice<T>(T Value, string Label);

/// <summary>화면에 보이는 한국어 이름. 편집 선택지는 3단계 설정 프로그램(NetSteer.App의 Choices)과 같은 말을 쓴다.</summary>
public static class Labels
{
    public static IReadOnlyList<Choice<RuleType>> RuleTypes { get; } =
        [new(RuleType.Destination, "대역·도메인"), new(RuleType.App, "앱")];

    public static IReadOnlyList<Choice<RuleAction>> RuleActions { get; } =
        [new(RuleAction.Route, "이 망으로 보냄"), new(RuleAction.Deny, "이 망 사용 금지")];

    public static IReadOnlyList<Choice<WhenDown>> WhenDowns { get; } =
        [new(WhenDown.Primary, "대표망으로 보냄"), new(WhenDown.Block, "막음")];

    public static IReadOnlyList<Choice<NetworkKind>> NetworkKinds { get; } =
        [new(NetworkKind.Wired, "유선"), new(NetworkKind.Wifi, "Wi-Fi"), new(NetworkKind.Tethering, "테더링"), new(NetworkKind.Equipment, "장비망"), new(NetworkKind.Vpn, "VPN")];

    public static IReadOnlyList<Choice<MatchTrust>> Trusts { get; } =
        [new(MatchTrust.None, "없음(약한 식별)"), new(MatchTrust.DomainAuthenticated, "도메인 인증된 망"), new(MatchTrust.GatewayMac, "게이트웨이 MAC")];

    public static IReadOnlyList<Choice<CommandKind>> CommandKinds { get; } =
        [new(CommandKind.Reapply, "다시 적용"), new(CommandKind.Diagnose, "환경 진단"), new(CommandKind.ResetToDefaults, "기본값 복원")];

    public static IReadOnlyList<Choice<DriverState>> DriverStates { get; } =
        [new(DriverState.NotInstalled, "설치 안 됨"), new(DriverState.Running, "실행 중"), new(DriverState.Stopped, "멈춤"), new(DriverState.Failed, "오류")];

    public static string Of<T>(IReadOnlyList<Choice<T>> choices, T value)
        where T : struct, Enum =>
        choices.FirstOrDefault(c => c.Value.Equals(value))?.Label ?? value.ToString();

    public static string Rule(RuleState state) => DashboardViewModel.Describe(state);

    public static string Driver(DriverState? state) => state is { } s ? Of(DriverStates, s) : "-";

    public static string Command(CommandKind kind) => Of(CommandKinds, kind);

    public static string Adapter(AdapterKind kind) => kind switch
    {
        AdapterKind.Ethernet => "유선",
        AdapterKind.Wifi => "Wi-Fi",
        AdapterKind.Mobile => "모바일·테더링",
        AdapterKind.Vpn => "VPN",
        _ => "기타",
    };

    public static string Enroll(EnrollState state) => state switch
    {
        EnrollState.Pending => "승인 대기",
        EnrollState.Approved => "승인됨",
        EnrollState.Rejected => "거절됨",
        EnrollState.Revoked => "폐기됨",
        _ => state.ToString(),
    };

    public static string Stage(ReleaseStage stage) => stage == ReleaseStage.Pilot ? "시범 PC에만" : "전체";

    /// <summary>sign-command의 --kind 값.</summary>
    public static string CommandArgument(CommandKind kind) => kind switch
    {
        CommandKind.Reapply => "reapply",
        CommandKind.Diagnose => "diagnose",
        CommandKind.ResetToDefaults => "reset",
        _ => throw new ArgumentOutOfRangeException(nameof(kind), kind, null),
    };
}
