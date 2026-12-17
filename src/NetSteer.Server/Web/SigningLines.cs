using System.Globalization;
using NetSteer.Contracts.Signing;

namespace NetSteer.Server.Web;

/// <summary>
/// 관리자 PC에서 그대로 실행할 서명 명령줄(서버는 서명하지 않는다). 키 이름은 관리자 PC마다 달라 자리 표시로 둔다.
/// 그룹 id는 영문 소문자·숫자·-만이고 PC id는 GUID라 따옴표가 필요 없다.
/// </summary>
public static class SigningLines
{
    public const string KeyPlaceholder = "<키 이름>";

    public static string DraftFile(string group, long version) => string.Create(CultureInfo.InvariantCulture, $"{group}-v{version}.json");

    public static string SignedFile(string group, long version) => string.Create(CultureInfo.InvariantCulture, $"{group}-v{version}.signed.json");

    /// <summary>정책 서명. 앞 버전 배포본이 있으면 --previous로 차이를 보며 서명한다.</summary>
    public static string Policy(string group, long version, bool hasPrevious)
    {
        var line = $"netsteer-policy sign --key {KeyPlaceholder} --in {DraftFile(group, version)} --out {SignedFile(group, version)}";
        return hasPrevious ? $"{line} --previous {SignedFile(group, version - 1)}" : line;
    }

    public static string Command(CommandKind kind, string group, IEnumerable<Guid> devices)
    {
        ArgumentNullException.ThrowIfNull(devices);
        var targets = string.Concat(devices.Select(d => $" --device {d:D}"));
        return $"netsteer-policy sign-command --key {KeyPlaceholder} --kind {Labels.CommandArgument(kind)} --group {group}{targets} --out command.json";
    }
}
