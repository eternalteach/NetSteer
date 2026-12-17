using NetSteer.Core.Addressing;
using NetSteer.Core.Configuration;
using NetSteer.Core.Planning;
using NetSteer.Service;

namespace NetSteer.Tests.Support;

/// <summary>가짜 Windows, 임시 저널 파일, 고정 시계로 엔진을 만든다.</summary>
internal sealed class EngineFixture : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "netsteer-tests", Guid.NewGuid().ToString("N"));

    public EngineFixture()
    {
        Directory.CreateDirectory(_dir);
        Platform.Host = Hosts.Of(
            Hosts.Wired(Ids.Wired, "192.168.0.5/24", "192.168.0.1"),
            Hosts.Wifi(Ids.Wifi, "HOME-5G", "192.168.1.20/24", "192.168.1.1"));
    }

    public FakePlatform Platform { get; } = new();

    public ManualTime Time { get; } = new(DateTimeOffset.Parse("2026-12-16T10:00:00Z", System.Globalization.CultureInfo.InvariantCulture));

    public NetSteerConfig Config { get; set; } = LabConfig();

    public string JournalPath => Path.Combine(_dir, "journal.json");

    public Engine CreateEngine() => new(Platform.Services(), () => Config, Journal.Open(JournalPath), Time, ProtectedList.Defaults);

    /// <summary>유선(home)과 Wi-Fi 두 망, 10.30.0.0/16을 유선으로 보내는 규칙, 대표망은 Wi-Fi.</summary>
    public static NetSteerConfig LabConfig() => new()
    {
        Networks =
        [
            new NetworkProfile { Id = "home", Name = "집 유선", Kind = NetworkKind.Wired, Match = new NetworkMatch { AdapterId = Ids.Wired } },
            new NetworkProfile { Id = "wifi", Name = "집 Wi-Fi", Kind = NetworkKind.Wifi, Match = new NetworkMatch { Ssid = "HOME-5G" } },
        ],
        Rules =
        [
            new Rule { Name = "실험실", Type = RuleType.Destination, Targets = ["10.30.0.0/16"], Action = RuleAction.Route, Use = "home" },
        ],
        Primary = new PrimarySettings { Order = ["wifi", "home"] },
        Options = new Options { Ipv6 = false },
    };

    public static RouteItem LabRoute() =>
        new(IpPrefix.Parse("10.30.0.0/16"), Ids.WiredGuid, System.Net.IPAddress.Parse("192.168.0.1"), Planner.RouteMetric, "실험실");

    public void Dispose()
    {
        try
        {
            Directory.Delete(_dir, recursive: true);
        }
        catch (IOException)
        {
            // 임시 폴더 정리 실패는 테스트 결과와 무관하다.
        }
    }
}

/// <summary>테스트에서 직접 움직이는 시계.</summary>
internal sealed class ManualTime(DateTimeOffset start) : TimeProvider
{
    private DateTimeOffset _now = start;

    public override DateTimeOffset GetUtcNow() => _now;

    public void Advance(TimeSpan by) => _now += by;
}
