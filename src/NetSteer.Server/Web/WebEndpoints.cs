using System.Text;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using NetSteer.Server.Admin;
using NetSteer.Server.Data;

namespace NetSteer.Server.Web;

/// <summary>웹 화면 밖의 작은 주소: 로그아웃, 유휴 시간 연장, 서명할 파일 내려받기.</summary>
public static class WebEndpoints
{
    public static void MapAdminWeb(this IEndpointRouteBuilder app)
    {
        // 폼 값을 받는 POST라 위조 방지 토큰을 확인한다(UseAntiforgery).
        app.MapPost("/logout", async ([FromForm] string? idle, SignInManager<AdminUser> signIn) =>
        {
            await signIn.SignOutAsync().ConfigureAwait(false);
            return Results.LocalRedirect(idle == "1" ? "/login?idle=1" : "/login");
        });

        // 화면을 쓰는 동안 로그인 쿠키의 유휴 시간을 이어 간다(쿠키 미들웨어가 필요하면 새 쿠키를 붙인다).
        app.MapGet("/session/ping", () => Results.NoContent()).RequireAuthorization();

        // [배포 준비]로 만든 서명할 내용. 바이트 그대로 내려준다(서명본이 이 바이트와 같아야 받는다).
        app.MapGet("/download/draft/{group}", async (string group, AdminQueries queries, CancellationToken cancellationToken) =>
        {
            var draft = await queries.DraftAsync(group, cancellationToken).ConfigureAwait(false);
            return draft is null
                ? Results.NotFound()
                : Results.File(Encoding.UTF8.GetBytes(draft.PayloadJson), "application/json", SigningLines.DraftFile(group, draft.Version));
        }).RequireAuthorization();

        // 배포한 서명본(다음 서명 때 --previous로 차이를 본다).
        app.MapGet("/download/release/{group}/{version:long}", async (string group, long version, AdminQueries queries, CancellationToken cancellationToken) =>
        {
            var release = (await queries.ReleasesAsync(group, cancellationToken).ConfigureAwait(false)).FirstOrDefault(r => r.Version == version);
            return release is null
                ? Results.NotFound()
                : Results.File(Encoding.UTF8.GetBytes(release.EnvelopeJson), "application/json", SigningLines.SignedFile(group, version));
        }).RequireAuthorization();
    }
}
