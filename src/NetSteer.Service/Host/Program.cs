using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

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

        var builder = Microsoft.Extensions.Hosting.Host.CreateApplicationBuilder(args);
        builder.Services.AddWindowsService(o => o.ServiceName = "NetSteer");
        builder.Services.AddHostedService<ServiceWorker>();
        builder.Build().Run();
        return 0;
    }
}
