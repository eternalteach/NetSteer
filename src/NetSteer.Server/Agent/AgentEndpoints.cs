using System.Text;
using System.Text.Json;
using NetSteer.Contracts.Agent;
using NetSteer.Server.Admin;
using NetSteer.Server.Data;

namespace NetSteer.Server.Agent;

/// <summary>에이전트 API(/agent/v1). 에이전트 포트에서만 열린다(<see cref="Hosting.PortRoles"/>).</summary>
public static class AgentEndpoints
{
    public const string Prefix = "/agent/v1";

    /// <summary>상태 보고 하나가 이보다 크면 받지 않는다.</summary>
    public const int MaxBodyBytes = 256 * 1024;

    public static void MapAgentApi(this IEndpointRouteBuilder app)
    {
        var api = app.MapGroup(Prefix);

        api.MapPost("/enroll", async (HttpContext http, EnrollmentService enrollment) =>
            await Handle<EnrollRequest, EnrollResponse>(http, async request => await enrollment.EnrollAsync(request, http.RequestAborted).ConfigureAwait(false)).ConfigureAwait(false));

        api.MapPost("/enroll/status", async (HttpContext http, EnrollmentService enrollment) =>
            await Handle<EnrollStatusRequest, EnrollStatusResponse>(http, request => enrollment.StatusAsync(request, http.RequestAborted)).ConfigureAwait(false));

        api.MapPost("/checkin", async (HttpContext http, DeviceAuthenticator auth, CheckInService checkIn) =>
        {
            var device = await DeviceAsync(http, auth).ConfigureAwait(false);
            return device is null
                ? Results.Unauthorized()
                : await Handle<StatusReport, CheckInResponse>(http, async report => await checkIn.CheckInAsync(device, report, http.RequestAborted).ConfigureAwait(false)).ConfigureAwait(false);
        });

        api.MapPost("/renew", async (HttpContext http, DeviceAuthenticator auth, EnrollmentService enrollment) =>
        {
            var device = await DeviceAsync(http, auth).ConfigureAwait(false);
            return device is null
                ? Results.Unauthorized()
                : await Handle<RenewRequest, RenewResponse>(http, async request => await enrollment.RenewAsync(device, request, http.RequestAborted).ConfigureAwait(false)).ConfigureAwait(false);
        });
    }

    private static async Task<Device?> DeviceAsync(HttpContext http, DeviceAuthenticator auth)
    {
        var certificate = await http.Connection.GetClientCertificateAsync(http.RequestAborted).ConfigureAwait(false);
        return await auth.AuthenticateAsync(certificate, http.RequestAborted).ConfigureAwait(false);
    }

    /// <summary>본문을 읽어 처리하고 JSON으로 답한다. null이면 404(없는 것과 같게), 거부면 400과 이유.</summary>
    private static async Task<IResult> Handle<TRequest, TResponse>(HttpContext http, Func<TRequest, Task<TResponse?>> handler)
        where TResponse : class
    {
        string body;
        if (http.Request.ContentLength is > MaxBodyBytes)
        {
            return Results.StatusCode(StatusCodes.Status413PayloadTooLarge);
        }

        using (var reader = new StreamReader(http.Request.Body, Encoding.UTF8))
        {
            var buffer = new char[MaxBodyBytes + 1];
            var read = await reader.ReadBlockAsync(buffer, http.RequestAborted).ConfigureAwait(false);
            if (read > MaxBodyBytes)
            {
                return Results.StatusCode(StatusCodes.Status413PayloadTooLarge);
            }

            body = new string(buffer, 0, read);
        }

        TRequest request;
        try
        {
            request = AgentJson.Parse<TRequest>(body);
        }
        catch (JsonException)
        {
            return Error("요청을 읽을 수 없습니다.");
        }

        try
        {
            var result = await handler(request).ConfigureAwait(false);
            return result is null ? Results.NotFound() : Results.Text(AgentJson.Serialize(result), "application/json", Encoding.UTF8);
        }
        catch (RejectedException ex)
        {
            return Error(ex.Message);
        }
    }

    private static IResult Error(string message) =>
        Results.Text(JsonSerializer.Serialize(new { error = message }), "application/json", Encoding.UTF8, StatusCodes.Status400BadRequest);
}
