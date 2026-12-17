namespace NetSteer.Server.Web;

public static class WebPaths
{
    /// <summary>로그인 뒤 돌아갈 곳. 이 사이트 안의 경로만 받는다(다른 사이트로 보내는 주소는 "/"로).</summary>
    public static string SafeReturn(string? returnUrl)
    {
        if (string.IsNullOrEmpty(returnUrl) || returnUrl[0] != '/' || returnUrl.StartsWith("//", StringComparison.Ordinal)
            || returnUrl.StartsWith("/\\", StringComparison.Ordinal) || returnUrl.Any(char.IsControl))
        {
            return "/";
        }

        return returnUrl;
    }
}
