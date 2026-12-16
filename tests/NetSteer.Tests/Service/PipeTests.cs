using NetSteer.Core.Planning;
using System.IO.Pipes;
using System.Net;
using NetSteer.Service;
using NetSteer.Service.Pipe;
using NetSteer.Tests.Support;

namespace NetSteer.Tests.Service;

public sealed class PipeTests : IDisposable
{
    private static readonly CallerIdentity User = new("PC\\kim", IsElevatedAdmin: false, IsOperator: false);
    private static readonly CallerIdentity Operator = new("PC\\kim", IsElevatedAdmin: false, IsOperator: true);
    private static readonly CallerIdentity Admin = new("PC\\admin", IsElevatedAdmin: true, IsOperator: false);

    private readonly EngineFixture _f = new();
    private readonly List<string> _audit = [];

    public void Dispose() => _f.Dispose();

    private PipeDispatcher Dispatcher(Engine engine) => new(engine, new Diagnostics(_f.Platform.Services()), _audit.Add);

    [Fact]
    public async Task Plain_user_can_read_status_but_cannot_change_anything()
    {
        using var engine = _f.CreateEngine();
        var dispatcher = Dispatcher(engine);

        var status = await dispatcher.HandleAsync(new PipeRequest(PipeRequestKind.Status), User, CancellationToken.None);
        var apply = await dispatcher.HandleAsync(new PipeRequest(PipeRequestKind.Apply), User, CancellationToken.None);
        var reset = await dispatcher.HandleAsync(new PipeRequest(PipeRequestKind.ResetToDefaults), User, CancellationToken.None);

        Assert.True(status.Ok);
        Assert.False(apply.Ok);
        Assert.False(reset.Ok);
        Assert.Empty(_f.Platform.Writes);
        Assert.Equal(2, _audit.Count(a => a.Contains("거부", StringComparison.Ordinal) && a.Contains("PC\\kim", StringComparison.Ordinal)));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Operator_or_elevated_admin_can_apply_and_keep(bool elevated)
    {
        using var engine = _f.CreateEngine();
        var dispatcher = Dispatcher(engine);
        var caller = elevated ? Admin : Operator;

        var apply = await dispatcher.HandleAsync(new PipeRequest(PipeRequestKind.Apply), caller, CancellationToken.None);
        var keep = await dispatcher.HandleAsync(new PipeRequest(PipeRequestKind.Keep) { ApplyId = apply.ApplyId }, caller, CancellationToken.None);

        Assert.True(apply.Ok, apply.Error);
        Assert.True(keep.Ok, keep.Error);
        Assert.Single(_f.Platform.RouteTable);
    }

    [Fact]
    public async Task Plain_user_can_read_the_effective_settings_with_locked_rules()
    {
        using var engine = _f.CreateEngine();
        var effective = new EffectiveSettings(_f.Config, ProtectedList.Defaults, new HashSet<string> { "실험실" }, PauseAllowed: false, []);
        var dispatcher = new PipeDispatcher(engine, new Diagnostics(_f.Platform.Services()), _audit.Add, settings: () => effective);

        var read = await dispatcher.HandleAsync(new PipeRequest(PipeRequestKind.ReadSettings), User, CancellationToken.None);

        Assert.True(read.Ok, read.Error);
        Assert.Equal(["실험실"], read.Settings!.Rules.Select(r => r.Name));
        Assert.Equal(["실험실"], read.LockedRules);
        Assert.False(read.PauseAllowed);
        Assert.Empty(_audit);
    }

    [Fact]
    public async Task Pause_is_refused_when_the_policy_locks_it()
    {
        using var engine = _f.CreateEngine();
        var locked = new EffectiveSettings(_f.Config, ProtectedList.Defaults, new HashSet<string>(), PauseAllowed: false, []);
        var dispatcher = new PipeDispatcher(engine, new Diagnostics(_f.Platform.Services()), _audit.Add, settings: () => locked);

        var pause = await dispatcher.HandleAsync(new PipeRequest(PipeRequestKind.Pause), Admin, CancellationToken.None);

        Assert.False(pause.Ok);
        Assert.False(engine.Status.Paused);
        Assert.Contains(_audit, a => a.StartsWith("거부:", StringComparison.Ordinal) && a.Contains("정책", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Preview_and_route_test_change_nothing()
    {
        using var engine = _f.CreateEngine();
        var dispatcher = Dispatcher(engine);

        var preview = await dispatcher.HandleAsync(new PipeRequest(PipeRequestKind.Preview), User, CancellationToken.None);
        var lab = await dispatcher.HandleAsync(new PipeRequest(PipeRequestKind.RouteTest) { Address = "10.30.9.9" }, User, CancellationToken.None);
        var web = await dispatcher.HandleAsync(new PipeRequest(PipeRequestKind.RouteTest) { Address = "93.184.216.34" }, User, CancellationToken.None);

        Assert.True(preview.Ok);
        Assert.Contains(preview.Changes, c => c.Text.StartsWith("Add route", StringComparison.Ordinal));
        Assert.Equal("home", lab.RouteTest!.NetworkId);
        Assert.Equal("실험실", lab.RouteTest.Rule);
        Assert.Equal("wifi", web.RouteTest!.NetworkId);
        Assert.Null(web.RouteTest.Rule);
        Assert.Empty(_f.Platform.Writes);
    }

    [Fact]
    public async Task Messages_cross_a_real_pipe_with_a_length_header()
    {
        var name = "netsteer-test-" + Guid.NewGuid().ToString("N")[..8];
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        await using var server = new NamedPipeServerStream(name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        await using var client = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous);
        await Task.WhenAll(server.WaitForConnectionAsync(timeout.Token), client.ConnectAsync(timeout.Token));

        // 쓰기와 읽기를 함께 돌린다. Windows 파이프는 버퍼가 작으면 상대가 읽을 때까지 쓰기가 끝나지 않는다.
        var reading = PipeProtocol.ReadAsync<PipeRequest>(server, timeout.Token);
        await PipeProtocol.WriteAsync(client, new PipeRequest(PipeRequestKind.RouteTest) { Address = IPAddress.Loopback.ToString() }, timeout.Token);
        var received = await reading;

        Assert.Equal(PipeRequestKind.RouteTest, received!.Kind);
        Assert.Equal("127.0.0.1", received.Address);
    }

    [Fact]
    public async Task Oversized_message_is_refused_before_reading_the_body()
    {
        using var stream = new MemoryStream();
        stream.Write(BitConverter.GetBytes(PipeProtocol.MaxMessageBytes + 1));
        stream.Position = 0;

        await Assert.ThrowsAsync<InvalidDataException>(() => PipeProtocol.ReadAsync<PipeRequest>(stream, CancellationToken.None));
    }

    [Fact]
    public async Task Malformed_request_gets_an_error_response()
    {
        using var engine = _f.CreateEngine();
        var dispatcher = Dispatcher(engine);

        var response = await dispatcher.HandleRawAsync("{not json", User, CancellationToken.None);

        Assert.False(response.Ok);
        Assert.NotNull(response.Error);
    }
}
