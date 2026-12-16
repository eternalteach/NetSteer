using System.Collections;
using System.Globalization;
using System.Windows.Data;
using NetSteer.App.Core;
using NetSteer.Core.Configuration;
using NetSteer.Core.Planning;

namespace NetSteer.App;

/// <summary>목록을 쉼표로 이어 한 칸에 보인다.</summary>
public sealed class JoinConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) =>
        value is IEnumerable items and not string ? string.Join(", ", items.Cast<object>()) : value?.ToString() ?? "";

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => Binding.DoNothing;
}

public sealed class NotConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) => value is not true;

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => value is not true;
}

/// <summary>true면 숨기고 false면 보인다.</summary>
public sealed class HiddenWhenTrueConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) =>
        value is true ? System.Windows.Visibility.Collapsed : System.Windows.Visibility.Visible;

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => Binding.DoNothing;
}

public sealed class RuleStateConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) =>
        value is RuleState state ? DashboardViewModel.Describe(state) : "";

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => Binding.DoNothing;
}

/// <summary>정책에서 온 항목(고칠 수 없음)에 자물쇠 표시.</summary>
public sealed class LockConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) => value is true ? "\U0001F512 회사 정책" : "";

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => Binding.DoNothing;
}

public sealed record Choice<T>(T Value, string Label);

/// <summary>콤보 상자에 넣을 선택지(화면에는 한국어 이름).</summary>
public static class Choices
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
}
