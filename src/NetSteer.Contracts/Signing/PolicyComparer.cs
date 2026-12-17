using System.Text.Json;
using NetSteer.Core.Configuration;

namespace NetSteer.Contracts.Signing;

/// <summary>서명하기 전에 관리자에게 보여 줄 "이전 서명본과 무엇이 다른가" 요약. 한 줄에 한 가지.</summary>
public static class PolicyComparer
{
    public static IReadOnlyList<string> Describe(PolicyDocument? previous, PolicyDocument next)
    {
        ArgumentNullException.ThrowIfNull(next);
        var lines = new List<string>();
        if (previous is null)
        {
            lines.Add($"새 정책: 그룹 {next.Group}, 버전 {next.Version}, 네트워크 {next.Settings.Networks.Count}개, 규칙 {next.Settings.Rules.Count}개");
            Locks(new PolicyLocks(), next.Locks, lines);
            Protected(new ProtectedAdditions(), next.Protected, lines);
            Revoked([], next.RevokedKeyIds, lines);
            return lines;
        }

        if (!string.Equals(previous.Group, next.Group, StringComparison.Ordinal))
        {
            lines.Add($"그룹: {previous.Group} → {next.Group}");
        }

        lines.Add($"버전: {previous.Version} → {next.Version}");
        Named("네트워크", previous.Settings.Networks, next.Settings.Networks, n => n.Id, lines);
        Named("규칙", previous.Settings.Rules, next.Settings.Rules, r => r.Name, lines);
        if (!previous.Settings.Primary.Order.SequenceEqual(next.Settings.Primary.Order, StringComparer.Ordinal))
        {
            lines.Add($"대표망 순서: {string.Join(", ", previous.Settings.Primary.Order)} → {string.Join(", ", next.Settings.Primary.Order)}");
        }

        if (!Same(previous.Settings.Primary with { Order = [] }, next.Settings.Primary with { Order = [] }))
        {
            lines.Add("대표망 확인 설정이 바뀜");
        }

        if (!Same(previous.Settings.Options, next.Settings.Options))
        {
            lines.Add("옵션이 바뀜");
        }

        Locks(previous.Locks, next.Locks, lines);
        Protected(previous.Protected, next.Protected, lines);
        Revoked(previous.RevokedKeyIds, next.RevokedKeyIds, lines);
        if (lines.Count == 1)
        {
            lines.Add("버전 말고는 바뀐 것이 없음");
        }

        return lines;
    }

    private static void Named<T>(string what, IReadOnlyList<T> before, IReadOnlyList<T> after, Func<T, string> key, List<string> lines)
    {
        var old = before.ToDictionary(key, StringComparer.Ordinal);
        var now = after.ToDictionary(key, StringComparer.Ordinal);
        lines.AddRange(now.Keys.Where(k => !old.ContainsKey(k)).Select(k => $"{what} 추가: {k}"));
        lines.AddRange(old.Keys.Where(k => !now.ContainsKey(k)).Select(k => $"{what} 삭제: {k}"));
        lines.AddRange(now.Keys.Where(k => old.TryGetValue(k, out var o) && !Same(o, now[k])).Select(k => $"{what} 변경: {k}"));
    }

    private static void Locks(PolicyLocks before, PolicyLocks after, List<string> lines)
    {
        Flag("로컬 규칙 허용", before.AllowLocalRules, after.AllowLocalRules, lines);
        Flag("일시 중지 허용", before.AllowPause, after.AllowPause, lines);
        Flag("관리 해제 허용", before.AllowUnmanage, after.AllowUnmanage, lines);
    }

    private static void Flag(string what, bool before, bool after, List<string> lines)
    {
        if (before != after)
        {
            lines.Add($"{what}: {Word(before)} → {Word(after)}");
        }
    }

    private static string Word(bool value) => value ? "예" : "아니오";

    private static void Protected(ProtectedAdditions before, ProtectedAdditions after, List<string> lines)
    {
        Listed("보호 앱", before.Apps, after.Apps, lines);
        Listed("보호 도메인", before.Domains, after.Domains, lines);
        Listed("보호 대역", before.Prefixes, after.Prefixes, lines);
    }

    private static void Revoked(IReadOnlyList<string> before, IReadOnlyList<string> after, List<string> lines) =>
        Listed("폐기 키", before, after, lines);

    private static void Listed(string what, IReadOnlyList<string> before, IReadOnlyList<string> after, List<string> lines)
    {
        lines.AddRange(after.Except(before, StringComparer.OrdinalIgnoreCase).Select(x => $"{what} 추가: {x}"));
        lines.AddRange(before.Except(after, StringComparer.OrdinalIgnoreCase).Select(x => $"{what} 삭제: {x}"));
    }

    private static bool Same<T>(T a, T b) =>
        JsonSerializer.Serialize(a, ConfigSerializer.Options) == JsonSerializer.Serialize(b, ConfigSerializer.Options);
}
