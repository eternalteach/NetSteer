using System.Reflection;
using NetSteer.Contracts.Agent;

namespace NetSteer.Tests.Contracts;

public class AgentMessageTests
{
    /// <summary>보안 설계 11번: PC는 원래 Wi-Fi 이름과 IP 주소를 서버로 보내지 않는다.</summary>
    [Fact]
    public void Status_report_carries_no_ssid_or_ip_address_fields()
    {
        var forbidden = new[] { "ssid", "address", "mac", "gateway", "dns", "description" };
        var names = AllPropertyNames(typeof(StatusReport)).ToList();

        Assert.NotEmpty(names);
        Assert.DoesNotContain(names, n => forbidden.Any(f => n.Contains(f, StringComparison.OrdinalIgnoreCase)));
        Assert.DoesNotContain(names, n => n.StartsWith("Ip", StringComparison.Ordinal));
    }

    [Fact]
    public void Status_report_and_check_in_response_round_trip_as_json()
    {
        var report = new StatusReport
        {
            DeviceId = "pc-0042",
            DeviceName = "DEV-PC-42",
            WindowsVersion = "10.0.26100",
            AgentVersion = "1.0.0",
            PolicyVersion = 7,
            PrimaryNetworkId = "corp",
            Adapters = [new AdapterReport(NetSteer.Core.Host.AdapterKind.Ethernet, "corp", true, true)],
            Rules = [new RuleReport("사내망", NetSteer.Core.Planning.RuleState.Applied, "corp", null)],
            DriverState = DriverState.NotInstalled,
            CommandResults = [new CommandResult(Guid.Parse("11111111-2222-3333-4444-555555555555"), true, "다시 적용함")],
            ReportedAt = DateTimeOffset.Parse("2026-12-16T10:00:00Z", System.Globalization.CultureInfo.InvariantCulture),
        };
        var response = new CheckInResponse { NextCheckInSeconds = 900 };

        var reportBack = AgentJson.Parse<StatusReport>(AgentJson.Serialize(report));
        var responseBack = AgentJson.Parse<CheckInResponse>(AgentJson.Serialize(response));

        Assert.Equal(AgentJson.Serialize(report), AgentJson.Serialize(reportBack));
        Assert.Equal(900, responseBack.NextCheckInSeconds);
        Assert.Null(responseBack.Policy);
        Assert.Empty(responseBack.Commands);
    }

    private static IEnumerable<string> AllPropertyNames(Type type, int depth = 0)
    {
        foreach (var property in type.GetProperties(BindingFlags.Public | BindingFlags.Instance))
        {
            yield return property.Name;
            var inner = property.PropertyType.IsGenericType ? property.PropertyType.GetGenericArguments()[0] : property.PropertyType;
            if (depth < 3 && inner.Namespace?.StartsWith("NetSteer", StringComparison.Ordinal) == true && !inner.IsEnum)
            {
                foreach (var name in AllPropertyNames(inner, depth + 1))
                {
                    yield return name;
                }
            }
        }
    }
}
