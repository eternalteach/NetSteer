namespace NetSteer.Tests.Support;

/// <summary>실제 Windows API를 부르는 시험. Windows(CI의 windows-latest)에서만 돌고 다른 곳에서는 건너뛴다.</summary>
public sealed class WindowsFactAttribute : FactAttribute
{
    public WindowsFactAttribute()
    {
        if (!OperatingSystem.IsWindows())
        {
            Skip = "Windows에서만 실행";
        }
    }
}
