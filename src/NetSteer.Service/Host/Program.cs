using System.Runtime.Versioning;
using System.Text;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using NetSteer.Platform.Windows;
using NetSteer.Service.Setup;

namespace NetSteer.Service.Host;

internal static class Program
{
    private static int Main(string[] args)
    {
        if (!OperatingSystem.IsWindows())
        {
            Console.Error.WriteLine("NetSteer 서비스는 Windows에서만 실행됩니다.");
            return 1;
        }

        if (SetupCommands.IsCommand(args))
        {
            return RunSetupCommand(args);
        }

        var builder = Microsoft.Extensions.Hosting.Host.CreateApplicationBuilder(args);
        builder.Services.AddWindowsService(o => o.ServiceName = "NetSteer");
        builder.Services.AddHostedService<ServiceWorker>();
        builder.Build().Run();
        return 0;
    }

    /// <summary>MSI와 복구 스크립트가 부르는 setup / reset / uninstall. 출력은 UTF-8(MSI 기록에 한글이 깨지지 않게).</summary>
    [SupportedOSPlatform("windows")]
    private static int RunSetupCommand(string[] args)
    {
        Console.InputEncoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);
        Console.OutputEncoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);
        var root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "NetSteer");
        var env = new SetupEnvironment(
            new ServiceFiles(root),
            WindowsPlatform.Create,
            new WindowsDeviceIdentity(),
            new WindowsLocalGroups(),
            new WindowsFolderAccess(),
            Console.In,
            Console.Out,
            Console.Error,
            Path.Combine(AppContext.BaseDirectory, "Reset-NetSteer.ps1"));
        try
        {
            return new SetupCommands(env).RunAsync(args, CancellationToken.None).GetAwaiter().GetResult();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.ComponentModel.Win32Exception or InvalidOperationException)
        {
            // 실패 이유를 남기고 실패 코드로 끝낸다. MSI 기록과 복구 스크립트가 이 출력을 보여준다.
            Console.Error.WriteLine($"실패: {ex.Message}");
            return 1;
        }
    }
}
