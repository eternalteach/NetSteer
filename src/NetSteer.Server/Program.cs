using NetSteer.Server.Hosting;

var builder = ServerHost.CreateBuilder(args);
var app = ServerHost.Build(builder);
await ServerHost.InitializeAsync(app).ConfigureAwait(false);
await app.RunAsync().ConfigureAwait(false);
