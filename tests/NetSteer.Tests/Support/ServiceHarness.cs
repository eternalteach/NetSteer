using NetSteer.App.Core;
using NetSteer.Core.Configuration;
using NetSteer.Service;
using NetSteer.Service.Pipe;

namespace NetSteer.Tests.Support;

/// <summary>가짜 Windows 위의 실제 ServiceLoop와 파이프 디스패처. 화면 뒤 판단을 서비스와 함께 시험한다.</summary>
internal sealed class ServiceHarness : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "netsteer-tests", Guid.NewGuid().ToString("N"));

    private ServiceHarness()
    {
        Directory.CreateDirectory(_root);
    }

    public EngineFixture F { get; } = new();

    public ServiceFiles Files => new(_root);

    public ServiceLoop Loop { get; private set; } = null!;

    public PipeDispatcher Dispatcher { get; private set; } = null!;

    public List<string> Log { get; } = [];

    public static async Task<ServiceHarness> StartAsync(NetSteerConfig? config = null)
    {
        var h = new ServiceHarness();
        File.WriteAllText(h.Files.ConfigPath, ConfigSerializer.Serialize(config ?? EngineFixture.LabConfig()));
        h.Loop = new ServiceLoop(h.Files, h.F.Platform.Services(), h.F.Time, location => new FilePolicySource(location), h.Log.Add);
        await h.Loop.StartAsync(CancellationToken.None);
        h.Dispatcher = new PipeDispatcher(h.Loop.Engine, new Diagnostics(h.F.Platform.Services()), h.Log.Add, control: h.Loop);
        return h;
    }

    public INetSteerClient Client(bool admin = true) =>
        new DispatcherClient(Dispatcher, new CallerIdentity(admin ? @"PC\admin" : @"PC\kim", IsElevatedAdmin: admin, IsOperator: false));

    public void Dispose()
    {
        Loop.Dispose();
        F.Dispose();
        Directory.Delete(_root, recursive: true);
    }
}

/// <summary>파이프 없이 디스패처를 바로 부르는 클라이언트. 실제 파이프와 같은 JSON 왕복을 거친다.</summary>
internal sealed class DispatcherClient(PipeDispatcher dispatcher, CallerIdentity caller) : INetSteerClient
{
    public List<PipeRequestKind> Sent { get; } = [];

    public async Task<PipeResponse> SendAsync(PipeRequest request, CancellationToken cancellationToken)
    {
        Sent.Add(request.Kind);
        var json = System.Text.Json.JsonSerializer.Serialize(request, ConfigSerializer.Options);
        var response = await dispatcher.HandleRawAsync(json, caller, cancellationToken);
        return System.Text.Json.JsonSerializer.Deserialize<PipeResponse>(System.Text.Json.JsonSerializer.Serialize(response, ConfigSerializer.Options), ConfigSerializer.Options)!;
    }
}

/// <summary>서비스가 꺼진 경우.</summary>
internal sealed class DownClient : INetSteerClient
{
    public Task<PipeResponse> SendAsync(PipeRequest request, CancellationToken cancellationToken) =>
        throw new ServiceUnavailableException();
}
