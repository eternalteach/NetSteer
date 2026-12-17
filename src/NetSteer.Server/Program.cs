using System.Text;
using NetSteer.Server.Hosting;

if (ServerSetupCommand.IsCommand(args))
{
    // 서버 MSI가 부른다. 출력은 UTF-8(MSI 기록에 한글이 깨지지 않게).
    if (!OperatingSystem.IsWindows())
    {
        Console.Error.WriteLine("setup과 uninstall은 Windows 서버 설치에서만 씁니다. 컨테이너는 환경 변수로 설정하세요.");
        return 2;
    }

    Console.InputEncoding = new UTF8Encoding(false);
    Console.OutputEncoding = new UTF8Encoding(false);
    var defaultData = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "NetSteer", "Server");
    try
    {
        return await ServerSetupCommand.RunAsync(args, Console.In, Console.Out, Console.Error, AppContext.BaseDirectory, defaultData, new WindowsServerFileAccess(),
            new WindowsServerFirewall(Environment.ProcessPath ?? Path.Combine(AppContext.BaseDirectory, "NetSteer.Server.exe"))).ConfigureAwait(false);
    }
    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException or System.ComponentModel.Win32Exception)
    {
        Console.Error.WriteLine($"실패: {ex.Message}");
        return 1;
    }
}

var builder = ServerHost.CreateBuilder(args);
var app = ServerHost.Build(builder);
await ServerHost.InitializeAsync(app).ConfigureAwait(false);
await app.RunAsync().ConfigureAwait(false);
return 0;
