using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text.Json;
using NetSteer.Core.Configuration;
using NetSteer.Core.Planning;

namespace NetSteer.Platform.Windows;

/// <summary>
/// Windows 방화벽(COM HNetCfg.FwPolicy2). 나가는 방향 차단 규칙만 만든다.
/// 이름은 "NetSteer:...", 설명(Description)에는 항목 JSON을 넣어 되읽는다.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsFirewallStore : IFirewallStore
{
    private const int DirectionOut = 2;
    private const int ActionBlock = 0;
    private const int AllProfiles = 0x7fffffff;
    private const int ModifyStateGroupPolicyOverride = 1;
    private const string Grouping = "NetSteer";

    public IReadOnlyList<FirewallItem> ListOwned()
    {
        var items = new List<FirewallItem>();
        foreach (var rule in Rules())
        {
            string name = rule.Name;
            if (!name.StartsWith(FirewallItem.NamePrefix, StringComparison.Ordinal))
            {
                continue;
            }

            string? description = rule.Description;
            if (string.IsNullOrEmpty(description))
            {
                continue;
            }

            items.Add(JsonSerializer.Deserialize<FirewallItem>(description, ConfigSerializer.Options)
                ?? throw new InvalidDataException($"방화벽 규칙 설명을 읽지 못함: {name}"));
        }

        return items;
    }

    public void Upsert(FirewallItem item)
    {
        ArgumentNullException.ThrowIfNull(item);
        if (item.Name.Contains('|', StringComparison.Ordinal))
        {
            throw new InvalidOperationException($"방화벽 규칙 이름에는 | 문자를 쓸 수 없음: {item.Name}");
        }

        Remove(item.Name);
        dynamic rule = Create("HNetCfg.FWRule");
        rule.Name = item.Name;
        rule.Description = StoredJson.Write(item);
        rule.Grouping = Grouping;
        rule.Direction = DirectionOut;
        rule.Action = ActionBlock;
        rule.Profiles = AllProfiles;
        if (item.AppPath is not null)
        {
            rule.ApplicationName = item.AppPath;
        }

        if (item.RemotePrefixes.Count > 0)
        {
            rule.RemoteAddresses = string.Join(',', item.RemotePrefixes.Select(p => p.ToString()));
        }

        if (item.AdapterId is { } adapterId)
        {
            rule.Interfaces = new object[] { AliasOf(adapterId) };
        }

        rule.Enabled = true;
        Policy().Rules.Add(rule);
    }

    public void Remove(string name)
    {
        var rules = Policy().Rules;
        foreach (var rule in Rules())
        {
            if (rule.Name == name)
            {
                rules.Remove(name);
                return;
            }
        }
    }

    public bool LocalRulesApply() => (int)Policy().LocalPolicyModifyState != ModifyStateGroupPolicyOverride;

    private static dynamic Policy() => Create("HNetCfg.FwPolicy2");

    private static IEnumerable<dynamic> Rules()
    {
        foreach (var rule in Policy().Rules)
        {
            yield return rule;
        }
    }

    private static dynamic Create(string progId)
    {
        var type = Type.GetTypeFromProgID(progId) ?? throw new InvalidOperationException($"{progId}를 찾지 못함");
        return Activator.CreateInstance(type) ?? throw new InvalidOperationException($"{progId}를 만들지 못함");
    }

    private static string AliasOf(Guid adapterId) =>
        NetworkInterface.GetAllNetworkInterfaces().FirstOrDefault(n => Guid.TryParse(n.Id, out var id) && id == adapterId)?.Name
        ?? throw new InvalidOperationException($"어댑터 {adapterId}를 찾지 못함");
}
