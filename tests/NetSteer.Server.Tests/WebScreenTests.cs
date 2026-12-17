using System.Net;
using NetSteer.Contracts.Agent;
using NetSteer.Contracts.Signing;
using NetSteer.Core.Configuration;
using NetSteer.Server.Admin;
using NetSteer.Server.Data;
using NetSteer.Server.Tests.Support;
using NetSteer.Server.Web;

namespace NetSteer.Server.Tests;

/// <summary>웹 화면 뒤 판단: PC 목록 거르기·정렬, 대시보드 숫자, 웹 정책 편집기, 서명 명령줄, 돌아갈 주소.</summary>
public sealed class WebScreenTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 17, 3, 0, 0, TimeSpan.Zero);

    private static DeviceRow Row(string name, string group = "team-a", DateTimeOffset? seen = null, long version = 1, StatusReport? report = null, bool unreadable = false) =>
        new(new Device { Id = Guid.NewGuid(), Name = name, GroupId = group, PublicKeySpki = "x", State = EnrollState.Approved, LastSeenAt = seen, PolicyVersion = version }, report, unreadable);

    private static StatusReport Report(string primary = "wifi", int errors = 0, int conflicts = 0, DriverState driver = DriverState.Running) => new()
    {
        DeviceId = "d",
        DeviceName = "d",
        PrimaryNetworkId = primary,
        Errors = [.. Enumerable.Range(0, errors).Select(i => $"오류 {i}")],
        Rules = [.. Enumerable.Range(0, conflicts).Select(i => new RuleReport($"r{i}", Core.Planning.RuleState.Conflict, null, null))],
        DriverState = driver,
    };

    [Fact]
    public void Device_list_filters_by_each_condition()
    {
        var ok = Row("가", seen: Now.AddMinutes(-1), version: 3, report: Report());
        var error = Row("나", seen: Now.AddMinutes(-30), version: 2, report: Report(errors: 1));
        var other = Row("다", group: "team-b", report: Report(primary: "home", driver: DriverState.Failed));
        var none = Row("라");
        DeviceRow[] rows = [ok, error, other, none];

        IReadOnlyList<DeviceRow> Pick(DeviceFilter f) => DeviceList.Apply(rows, f, DeviceSort.Name, false, Now);

        Assert.Equal([ok, error, none], Pick(new DeviceFilter { Group = "team-a" }));
        Assert.Equal([ok], Pick(new DeviceFilter { Online = true }));
        Assert.Equal([error, other], Pick(new DeviceFilter { Problem = true }));
        Assert.Equal([error], Pick(new DeviceFilter { PolicyVersion = 2 }));
        Assert.Equal([other], Pick(new DeviceFilter { Primary = "home" }));
        Assert.Equal([other], Pick(new DeviceFilter { Driver = DriverState.Failed }));
        Assert.Equal([error], Pick(new DeviceFilter { Text = "나" }));
        Assert.Equal([none], Pick(new DeviceFilter { Text = none.Device.Id.ToString("D")[..8].ToUpperInvariant() }));
    }

    [Fact]
    public void Device_list_sorts_by_result_severity_and_breaks_ties_by_name()
    {
        var unreadable = Row("마", unreadable: true);
        var error = Row("나", report: Report(errors: 1));
        var conflict = Row("다", report: Report(conflicts: 1));
        var none = Row("라");
        var okB = Row("사", report: Report());
        var okA = Row("가", report: Report());

        var sorted = DeviceList.Apply([unreadable, error, conflict, none, okB, okA], new DeviceFilter(), DeviceSort.Result, false, Now);
        var reversed = DeviceList.Apply([okA, okB, none, conflict, error, unreadable], new DeviceFilter(), DeviceSort.Result, true, Now);

        Assert.Equal([okA, okB, none, conflict, error, unreadable], sorted);
        Assert.Equal([unreadable, error, conflict, none, okA, okB], reversed);
    }

    [Fact]
    public void Device_list_sorts_never_seen_pcs_last_when_newest_first()
    {
        var never = Row("가");
        var old = Row("나", seen: Now.AddDays(-2));
        var recent = Row("다", seen: Now.AddMinutes(-2));

        Assert.Equal([recent, old, never], DeviceList.Apply([never, old, recent], new DeviceFilter(), DeviceSort.LastSeen, true, Now));
    }

    [Fact]
    public async Task Dashboard_counts_approved_online_problem_and_waiting_pcs()
    {
        await using var server = await ServerFixture.StartAsync();
        await server.DbAsync(async db =>
        {
            db.Groups.Add(new DeviceGroup { Id = "team-a", Name = "A" });
            db.Devices.AddRange(
                new Device { Id = Guid.NewGuid(), Name = "가", GroupId = "team-a", PublicKeySpki = "x", State = EnrollState.Approved, LastSeenAt = server.Time.Now, LatestReportJson = AgentJson.Serialize(Report()) },
                new Device { Id = Guid.NewGuid(), Name = "나", GroupId = "team-a", PublicKeySpki = "x", State = EnrollState.Approved, LastSeenAt = server.Time.Now.AddHours(-1), LatestReportJson = AgentJson.Serialize(Report(errors: 2)) },
                new Device { Id = Guid.NewGuid(), Name = "다", GroupId = "team-a", PublicKeySpki = "x", State = EnrollState.Approved, LatestReportJson = "{깨진" },
                new Device { Id = Guid.NewGuid(), Name = "라", GroupId = "team-a", PublicKeySpki = "x", State = EnrollState.Pending },
                new Device { Id = Guid.NewGuid(), Name = "마", GroupId = "team-a", PublicKeySpki = "x", State = EnrollState.Revoked });
            return await db.SaveChangesAsync();
        });

        var summary = await server.WithAsync<AdminQueries, DashboardSummary>(q => q.DashboardAsync());

        Assert.Equal(3, summary.Total);
        Assert.Equal(1, summary.Online);
        Assert.Equal(2, summary.WithProblems);
        Assert.Equal(1, summary.Pending);
        Assert.Equal(["나", "다"], summary.Problems.Select(p => p.Device.Name).Order());
        Assert.Contains(summary.Problems, p => p.ReportUnreadable && p.Result == "보고를 읽을 수 없음");
    }

    private static PolicyDocument Released() => new()
    {
        Group = "team-a",
        Version = 3,
        Settings = new NetSteerConfig
        {
            Networks =
            [
                new NetworkProfile
                {
                    Id = "office", Name = "사무실 유선", Kind = NetworkKind.Wired,
                    Match = new NetworkMatch { DnsSuffix = "corp.example", AdapterMac = "00-11-22-33-44-55" },
                    Dns = [IPAddress.Parse("10.0.0.53")],
                },
                new NetworkProfile { Id = "wifi", Name = "Wi-Fi", Kind = NetworkKind.Wifi, Match = new NetworkMatch { Ssid = "CORP" } },
            ],
            Rules =
            [
                new Rule
                {
                    Name = "사내", Type = RuleType.Destination, Targets = ["10.0.0.0/8"], Action = RuleAction.Route, Use = "office",
                    AllowOutsideVpn = true, DomainRoutes = new DomainRouteSettings { MaxRoutes = 32 },
                },
            ],
            Primary = new PrimarySettings { Order = ["wifi", "office"] },
        },
        Locks = new PolicyLocks { AllowPause = true },
        Protected = new ProtectedAdditions { Domains = ["sso.corp.example"] },
    };

    [Fact]
    public void Policy_editor_starts_from_the_release_and_summarises_changes_like_the_pc_screen()
    {
        var editor = new PolicyEditor("team-a", Released(), draft: null);

        Assert.True(editor.AllowPause);
        Assert.Equal("sso.corp.example", editor.ProtectedDomains);
        Assert.Equal($"wifi{Environment.NewLine}office", editor.PrimaryOrder);
        Assert.Equal(["버전: 3 → 4", "버전 말고는 바뀐 것이 없음"], editor.Summary());
        Assert.Equal(4, editor.Document().Version);

        editor.NewRule();
        editor.Rule.Name = "장비";
        editor.Rule.Targets = "10.40.0.0/16";
        editor.Rule.Use = "office";
        Assert.True(editor.SaveRule());
        editor.AllowPause = false;

        Assert.Contains("규칙 추가: 장비", editor.Summary());
        Assert.Contains(editor.Summary(), l => l.StartsWith("일시 중지 허용", StringComparison.Ordinal));
        Assert.False(editor.HasErrors);
    }

    [Fact]
    public void Policy_editor_keeps_fields_its_form_does_not_show()
    {
        var editor = new PolicyEditor("team-a", Released(), draft: null);

        editor.EditRule("사내");
        editor.Rule.Targets = "10.0.0.0/8\n172.16.0.0/12";
        Assert.True(editor.SaveRule());
        editor.EditNetwork("office");
        editor.Network.Id = "hq";
        Assert.True(editor.SaveNetwork(), string.Join(" / ", editor.Errors));

        var settings = editor.Document().Settings;
        var rule = Assert.Single(settings.Rules);
        Assert.True(rule.AllowOutsideVpn);
        Assert.Equal(32, rule.DomainRoutes!.MaxRoutes);
        var network = settings.Networks.Single(n => n.Id == "hq");
        Assert.Equal([IPAddress.Parse("10.0.0.53")], network.Dns);
        Assert.Equal("00-11-22-33-44-55", network.Match.AdapterMac);
        Assert.Equal(["wifi", "hq"], settings.Primary.Order);
    }

    [Fact]
    public void Policy_editor_reports_the_same_problems_and_refuses_unknown_primary_ids()
    {
        var editor = new PolicyEditor("team-a", Released(), draft: null);

        editor.PrimaryOrder = "wifi\nlte";
        Assert.False(editor.SavePrimary());
        Assert.Contains("lte", Assert.Single(editor.Errors), StringComparison.Ordinal);

        editor.ProtectedPrefixes = "10.0.0.1/8";
        Assert.True(editor.HasErrors);
        Assert.Contains(editor.Issues(), i => i.Message.Contains("10.0.0.1/8", StringComparison.Ordinal));

        editor.NewRule();
        editor.Rule.Name = "빈 규칙";
        Assert.False(editor.SaveRule());
        Assert.NotEmpty(editor.Errors);
    }

    [Fact]
    public void Policy_editor_continues_a_prepared_draft_against_the_release()
    {
        var draft = Released() with { Version = 4, Locks = new PolicyLocks { AllowLocalRules = true } };

        var editor = new PolicyEditor("team-a", Released(), draft);

        Assert.True(editor.AllowLocalRules);
        Assert.Equal(4, editor.Document().Version);
        Assert.Contains(editor.Summary(), l => l.StartsWith("로컬 규칙 허용", StringComparison.Ordinal));
    }

    [Fact]
    public void Signing_lines_name_the_files_the_page_offers()
    {
        Assert.Equal("netsteer-policy sign --key <키 이름> --in team-a-v1.json --out team-a-v1.signed.json", SigningLines.Policy("team-a", 1, hasPrevious: false));
        Assert.Equal(
            "netsteer-policy sign --key <키 이름> --in team-a-v5.json --out team-a-v5.signed.json --previous team-a-v4.signed.json",
            SigningLines.Policy("team-a", 5, hasPrevious: true));
        var a = Guid.Parse("11111111-2222-3333-4444-555555555555");
        var b = Guid.Parse("66666666-7777-8888-9999-000000000000");
        Assert.Equal(
            $"netsteer-policy sign-command --key <키 이름> --kind diagnose --group team-a --device {a:D} --device {b:D} --out command.json",
            SigningLines.Command(CommandKind.Diagnose, "team-a", [a, b]));
    }

    [Theory]
    [InlineData(null, "/")]
    [InlineData("", "/")]
    [InlineData("/devices?group=a", "/devices?group=a")]
    [InlineData("//evil.example/", "/")]
    [InlineData("/\\evil.example", "/")]
    [InlineData("https://evil.example/", "/")]
    [InlineData("devices", "/")]
    [InlineData("/a\nb", "/")]
    public void Return_address_stays_on_this_site(string? given, string expected) => Assert.Equal(expected, WebPaths.SafeReturn(given));

    [Fact]
    public void Qr_code_is_an_svg_for_the_authenticator_uri()
    {
        var svg = QrCode.Svg("otpauth://totp/NetSteer:kim?secret=JBSWY3DPEHPK3PXP&issuer=NetSteer");
        Assert.StartsWith("<svg", svg.TrimStart(), StringComparison.Ordinal);
        Assert.Contains("<rect", svg, StringComparison.Ordinal);
    }
}
