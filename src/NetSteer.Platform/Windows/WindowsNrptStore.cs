using System.Runtime.Versioning;
using System.Text.Json;
using Microsoft.Management.Infrastructure;
using Microsoft.Win32;
using NetSteer.Core.Configuration;
using NetSteer.Core.Planning;

namespace NetSteer.Platform.Windows;

/// <summary>
/// 로컬 NRPT. Add-/Get-/Remove-DnsClientNrptRule이 부르는 WMI 클래스(root/Microsoft/Windows/DNS의
/// PS_DnsClientNrptRule)의 정적 메서드를 그대로 쓴다. 표시 이름은 "NetSteer:규칙",
/// 설명(Comment)에는 항목 JSON을 넣어 되읽는다.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsNrptStore : INrptStore
{
    private const string CimNamespace = @"root\Microsoft\Windows\DNS";
    private const string CimClass = "PS_DnsClientNrptRule";
    private const string GroupPolicyKey = @"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig";

    public IReadOnlyList<NrptItem> ListOwned() =>
        [.. Owned().Select(r => JsonSerializer.Deserialize<NrptItem>(r.Comment, ConfigSerializer.Options)
            ?? throw new InvalidDataException($"NRPT 설명을 읽지 못함: {r.Comment}"))];

    public void Upsert(NrptItem item)
    {
        ArgumentNullException.ThrowIfNull(item);
        Remove(item.Namespace);
        using var session = CimSession.Create(null);
        using var parameters = new CimMethodParametersCollection
        {
            CimMethodParameter.Create("Namespace", new[] { item.Namespace }, CimType.StringArray, CimFlags.In),
            CimMethodParameter.Create("NameServers", item.Servers.Select(s => s.ToString()).ToArray(), CimType.StringArray, CimFlags.In),
            CimMethodParameter.Create("DisplayName", item.DisplayName, CimType.String, CimFlags.In),
            CimMethodParameter.Create("Comment", StoredJson.Write(item), CimType.String, CimFlags.In),
        };
        using var result = session.InvokeMethod(CimNamespace, CimClass, "Add", parameters);
        Check(result, $"NRPT 추가 {item.Namespace}");
    }

    public void Remove(string ns)
    {
        foreach (var rule in Owned().Where(r => r.Namespaces.Contains(ns, StringComparer.OrdinalIgnoreCase)))
        {
            using var session = CimSession.Create(null);
            using var parameters = new CimMethodParametersCollection
            {
                CimMethodParameter.Create("Name", rule.Name, CimType.String, CimFlags.In),
                CimMethodParameter.Create("Force", true, CimType.Boolean, CimFlags.In),
            };
            using var result = session.InvokeMethod(CimNamespace, CimClass, "Remove", parameters);
            Check(result, $"NRPT 삭제 {ns}");
        }
    }

    public bool GroupPolicyNrptPresent()
    {
        using var key = Registry.LocalMachine.OpenSubKey(GroupPolicyKey);
        return key is not null && key.GetSubKeyNames().Length > 0;
    }

    private sealed record StoredRule(string Name, string[] Namespaces, string Comment);

    private static List<StoredRule> Owned()
    {
        using var session = CimSession.Create(null);
        using var parameters = new CimMethodParametersCollection();
        using var result = session.InvokeMethod(CimNamespace, CimClass, "Get", parameters);
        Check(result, "NRPT 읽기");
        var rules = new List<StoredRule>();
        foreach (var rule in Output(result))
        {
            using (rule)
            {
                if (rule.CimInstanceProperties["DisplayName"]?.Value is string display && display.StartsWith(FirewallItem.NamePrefix, StringComparison.Ordinal)
                    && rule.CimInstanceProperties["Comment"]?.Value is string comment && comment.Length > 0)
                {
                    rules.Add(new StoredRule(
                        rule.CimInstanceProperties["Name"]?.Value as string ?? "",
                        rule.CimInstanceProperties["Namespace"]?.Value as string[] ?? [],
                        comment));
                }
            }
        }

        return rules;
    }

    /// <summary>cmdlet용 클래스는 결과를 "cmdletOutput" 출력 인자로 돌려준다.</summary>
    private static CimInstance[] Output(CimMethodResult result)
    {
        foreach (var parameter in result.OutParameters)
        {
            if (string.Equals(parameter.Name, "cmdletOutput", StringComparison.OrdinalIgnoreCase))
            {
                return parameter.Value switch
                {
                    CimInstance[] many => many,
                    CimInstance one => [one],
                    _ => [],
                };
            }
        }

        return [];
    }

    private static void Check(CimMethodResult result, string what)
    {
        if (result.ReturnValue?.Value is uint code && code != 0)
        {
            throw new InvalidOperationException($"{what} 실패({code})");
        }
    }
}
