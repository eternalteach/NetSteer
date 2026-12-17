using System.Security.Principal;

namespace NetSteer.Tests.Support;

/// <summary>Windows이고 관리자 권한일 때만 실행(로컬 컴퓨터 키와 인증서 저장소에 쓰는 시험). GitHub의 windows-latest는 관리자다.</summary>
public sealed class WindowsAdminFactAttribute : FactAttribute
{
    public WindowsAdminFactAttribute()
    {
        if (!OperatingSystem.IsWindows())
        {
            Skip = "Windows에서만 실행";
            return;
        }

        using var identity = WindowsIdentity.GetCurrent();
        if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
        {
            Skip = "로컬 컴퓨터 저장소에 쓰려면 관리자 권한이 필요함";
        }
    }
}
