using System.Net;
using System.Runtime.Versioning;
using System.Text.Json;
using Microsoft.Management.Infrastructure;
using Microsoft.Win32;
using NetSteer.Core.Configuration;
using NetSteer.Core.Planning;

namespace NetSteer.Platform.Windows;

/// <summary>
/// 로컬 NRPT(WMI root/Microsoft/Windows/DNS의 MSFT_DnsClientNrptRule, Add-DnsClientNrptRule과 같은 곳).
/// 표시 이름은 "NetSteer:규칙", 설명(Comment)에는 항목 JSON을 넣어 되읽는다.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsNrptStore : INrptStore
{
    private const string CimNamespace = @"root\Microsoft\Windows\DNS";
    private const string CimClass = "MSFT_DnsClientNrptRule";
    private const string GroupPolicyKey = @"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig";

    public IReadOnlyList<NrptItem> ListOwned()
    {
        using var session = CimSession.Create(null);
        var items = new List<NrptItem>();
        foreach (var rule in Owned(session))
        {
            using (rule)
            {
                var comment = rule.CimInstanceProperties["Comment"]?.Value as string;
                if (!string.IsNullOrEmpty(comment))
                {
                    items.Add(JsonSerializer.Deserialize<NrptItem>(comment, ConfigSerializer.Options)
                        ?? throw new InvalidDataException($"NRPT 설명을 읽지 못함: {comment}"));
                }
            }
        }

        return items;
    }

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
            CimMethodParameter.Create("Comment", JsonSerializer.Serialize(item, ConfigSerializer.Options), CimType.String, CimFlags.In),
        };
        using var result = session.InvokeMethod(CimNamespace, CimClass, "Add", parameters);
        Check(result, $"NRPT 추가 {item.Namespace}");
    }

    public void Remove(string ns)
    {
        using var session = CimSession.Create(null);
        foreach (var rule in Owned(session))
        {
            using (rule)
            {
                if (rule.CimInstanceProperties["Namespace"]?.Value is string[] names && names.Contains(ns, StringComparer.OrdinalIgnoreCase))
                {
                    session.DeleteInstance(CimNamespace, rule);
                }
            }
        }
    }

    public bool GroupPolicyNrptPresent()
    {
        using var key = Registry.LocalMachine.OpenSubKey(GroupPolicyKey);
        return key is not null && key.GetSubKeyNames().Length > 0;
    }

    private static List<CimInstance> Owned(CimSession session)
    {
        var owned = new List<CimInstance>();
        foreach (var rule in session.EnumerateInstances(CimNamespace, CimClass))
        {
            if (rule.CimInstanceProperties["DisplayName"]?.Value is string name && name.StartsWith(FirewallItem.NamePrefix, StringComparison.Ordinal))
            {
                owned.Add(rule);
            }
            else
            {
                rule.Dispose();
            }
        }

        return owned;
    }

    private static void Check(CimMethodResult result, string what)
    {
        if (result.ReturnValue?.Value is uint code && code != 0)
        {
            throw new InvalidOperationException($"{what} 실패({code})");
        }
    }
}
