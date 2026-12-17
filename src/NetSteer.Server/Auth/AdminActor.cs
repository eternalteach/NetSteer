using System.Security.Claims;
using NetSteer.Server.Data;

namespace NetSteer.Server.Auth;

/// <summary>로그인한 사람. 웹 화면이 쿠키의 클레임에서 만든다.</summary>
public sealed record AdminActor(string UserId, string UserName, bool IsAdmin)
{
    public static AdminActor? From(ClaimsPrincipal? principal)
    {
        if (principal?.Identity?.IsAuthenticated != true)
        {
            return null;
        }

        var id = principal.FindFirstValue(ClaimTypes.NameIdentifier);
        var name = principal.FindFirstValue(ClaimTypes.Name);
        return id is null || name is null ? null : new AdminActor(id, name, principal.IsInRole(Roles.Admin));
    }
}
