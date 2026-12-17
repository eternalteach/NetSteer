using System.Net;
using NetSteer.Core.Addressing;
using NetSteer.Server.Hosting;
using NetSteer.Server.Tests.Support;

namespace NetSteer.Server.Tests;

/// <summary>설계 "웹 화면 보호": 에이전트 API와 관리 화면은 다른 포트, 관리 화면은 허용 대역에서만.</summary>
public sealed class PortRoleTests
{
    [Fact]
    public async Task Agent_port_serves_only_the_agent_api_and_admin_port_never_does()
    {
        await using var server = await ServerFixture.StartAsync();

        using var adminOnAgentPort = await server.GetAsync("/", ServerFixture.AgentPort, "10.0.0.5");
        using var agentOnAdminPort = await server.PostAsync("/agent/v1/enroll", "{}", port: ServerFixture.AdminPort, remote: "127.0.0.1");
        using var agentOnAgentPort = await server.PostAsync("/agent/v1/enroll", "{}");
        using var unknownPort = await server.GetAsync("/", 80, "127.0.0.1");

        Assert.Equal(HttpStatusCode.NotFound, adminOnAgentPort.StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, agentOnAdminPort.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, agentOnAgentPort.StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, unknownPort.StatusCode);
    }

    [Fact]
    public async Task Admin_port_without_ranges_answers_only_the_server_itself()
    {
        await using var server = await ServerFixture.StartAsync();

        using var outside = await server.GetAsync("/", ServerFixture.AdminPort, "10.0.0.5");
        using var local = await server.GetAsync("/", ServerFixture.AdminPort, "::1");

        Assert.Equal(HttpStatusCode.Forbidden, outside.StatusCode);
        Assert.NotEqual(HttpStatusCode.Forbidden, local.StatusCode);
    }

    [Fact]
    public async Task Admin_port_with_ranges_answers_those_ranges_including_mapped_ipv4()
    {
        await using var server = await ServerFixture.StartAsync(o => o.AdminSite.AllowedRanges.Add("10.1.0.0/24"));

        using var inside = await server.GetAsync("/", ServerFixture.AdminPort, "::ffff:10.1.0.20");
        using var outside = await server.GetAsync("/", ServerFixture.AdminPort, "10.1.1.20");

        Assert.NotEqual(HttpStatusCode.Forbidden, inside.StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, outside.StatusCode);
    }

    [Fact]
    public void Bad_range_stops_the_server_from_starting()
    {
        Assert.Throws<InvalidOperationException>(() => PortRoles.ParseRanges(["10.1.0.1/24"]));
        Assert.False(PortRoles.IsAllowed(null, []));
        Assert.True(PortRoles.IsAllowed(IPAddress.Parse("fd00::5"), [IpPrefix.Parse("fd00::/8")]));
    }

    [Fact]
    public async Task Oversized_agent_body_is_refused()
    {
        await using var server = await ServerFixture.StartAsync();

        using var response = await server.PostAsync("/agent/v1/enroll", "\"" + new string('a', 300_000) + "\"");

        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, response.StatusCode);
    }
}
