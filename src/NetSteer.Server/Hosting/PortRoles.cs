using System.Net;
using NetSteer.Core.Addressing;

namespace NetSteer.Server.Hosting;

/// <summary>
/// 포트 나누기(설계 "웹 화면 보호"): 에이전트 포트에는 에이전트 API만, 관리 화면 포트에는 웹 화면만 연다.
/// 관리 화면은 허용 대역(비우면 서버 자신)에서 온 요청만 받는다.
/// </summary>
public sealed class PortRoles
{
    private readonly RequestDelegate _next;
    private readonly ServerOptions _options;
    private readonly IReadOnlyList<IpPrefix> _ranges;

    public PortRoles(RequestDelegate next, ServerOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        _next = next;
        _options = options;
        _ranges = ParseRanges(options.AdminSite.AllowedRanges);
    }

    public static IReadOnlyList<IpPrefix> ParseRanges(IEnumerable<string> ranges)
    {
        ArgumentNullException.ThrowIfNull(ranges);
        var parsed = new List<IpPrefix>();
        foreach (var text in ranges)
        {
            parsed.Add(IpPrefix.TryParse(text, out var prefix)
                ? prefix
                : throw new InvalidOperationException($"관리 화면 허용 대역 \"{text}\"을 읽을 수 없습니다. 10.1.0.0/24 같은 CIDR로 적으세요."));
        }

        return parsed;
    }

    /// <summary>서버 자신은 늘 허용하고, 그 밖에는 허용 대역 안의 주소만.</summary>
    public static bool IsAllowed(IPAddress? remote, IReadOnlyList<IpPrefix> ranges)
    {
        ArgumentNullException.ThrowIfNull(ranges);
        if (remote is null)
        {
            return false;
        }

        var address = remote.IsIPv4MappedToIPv6 ? remote.MapToIPv4() : remote;
        return IPAddress.IsLoopback(address) || ranges.Any(r => r.Contains(address));
    }

    public Task InvokeAsync(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        var port = context.Connection.LocalPort;
        var agentPath = context.Request.Path.StartsWithSegments("/agent", StringComparison.OrdinalIgnoreCase);
        if (port == _options.AgentApi.Port)
        {
            return agentPath ? _next(context) : NotFound(context);
        }

        if (port == _options.AdminSite.Port && !agentPath)
        {
            if (!IsAllowed(context.Connection.RemoteIpAddress, _ranges))
            {
                context.Response.StatusCode = StatusCodes.Status403Forbidden;
                return Task.CompletedTask;
            }

            // 관리 화면: 다른 사이트 안에 넣어 보여주지 않고(클릭 가로채기 방지), 화면 내용을 캐시에 남기지 않는다
            // (토큰 원문, 복구 코드처럼 한 번만 보여주는 값이 있다). 정적 파일은 자기 캐시 헤더로 덮어쓴다.
            var headers = context.Response.Headers;
            headers.XFrameOptions = "DENY";
            headers.XContentTypeOptions = "nosniff";
            headers.ContentSecurityPolicy = "frame-ancestors 'none'";
            headers["Referrer-Policy"] = "no-referrer";
            headers.CacheControl = "no-cache, no-store"; // 위조 방지 토큰이 쓰는 값과 같게(다르면 덮어쓰며 경고를 남긴다)
            headers.Pragma = "no-cache";
            return _next(context);
        }

        return NotFound(context);
    }

    private static Task NotFound(HttpContext context)
    {
        context.Response.StatusCode = StatusCodes.Status404NotFound;
        return Task.CompletedTask;
    }
}
