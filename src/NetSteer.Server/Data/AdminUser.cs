using Microsoft.AspNetCore.Identity;

namespace NetSteer.Server.Data;

/// <summary>관리 화면 계정. 역할은 <see cref="Roles"/>의 두 가지.</summary>
public sealed class AdminUser : IdentityUser
{
    /// <summary>2단계 인증 다시 받기에서 마지막으로 받아들인 TOTP 시간 구간. 같은 코드는 두 번 받지 않는다.</summary>
    public long LastTotpStep { get; set; }

    public bool Disabled { get; set; }
}

public static class Roles
{
    public const string Admin = "admin";
    public const string Viewer = "viewer";
}
