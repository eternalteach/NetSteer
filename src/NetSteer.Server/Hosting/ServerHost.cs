using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection.Extensions;
using NetSteer.Server.Admin;
using NetSteer.Server.Agent;
using NetSteer.Server.Auth;
using NetSteer.Server.Data;
using NetSteer.Server.Web;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.Components.Server.Circuits;

namespace NetSteer.Server.Hosting;

/// <summary>서버 조립. Program과 테스트가 같은 조립을 쓴다.</summary>
public static partial class ServerHost
{
    public static WebApplicationBuilder CreateBuilder(string[] args, Action<ServerOptions>? configure = null)
    {
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { Args = args, ContentRootPath = AppContext.BaseDirectory });
        builder.Host.UseWindowsService(o => o.ServiceName = "NetSteer.Server");

        var options = builder.Configuration.GetSection(ServerOptions.Section).Get<ServerOptions>() ?? new ServerOptions();
        configure?.Invoke(options);
        var dataDirectory = options.ResolveDataDirectory(builder.Environment.ContentRootPath);
        Directory.CreateDirectory(dataDirectory);

        var services = builder.Services;
        services.AddSingleton(options);
        services.AddSingleton(new ServerPaths(dataDirectory));
        services.TryAddSingleton(TimeProvider.System);
        services.AddDbContext<ServerDb>(o => o.UseSqlite($"Data Source={Path.Combine(dataDirectory, options.Database)}"));

        var protection = services.AddDataProtection()
            .SetApplicationName("NetSteer.Server")
            .PersistKeysToFileSystem(new DirectoryInfo(Path.Combine(dataDirectory, "protection-keys")));
        if (OperatingSystem.IsWindows())
        {
            protection.ProtectKeysWithDpapi(protectToLocalMachine: true);
        }

        services.AddSingleton<KeyProtector>();
        services.AddSingleton<IDeviceCertificateIssuer>(sp => new LocalDeviceCertificateAuthority(
            Path.Combine(dataDirectory, "ca"), sp.GetRequiredService<KeyProtector>(), sp.GetRequiredService<TimeProvider>()));
        services.AddSingleton(sp => new ServerCertificate(
            options, dataDirectory, sp.GetRequiredService<KeyProtector>(), sp.GetRequiredService<TimeProvider>()));

        services.AddScoped<AuditLog>();
        services.AddScoped<GroupService>();
        services.AddScoped<EnrollmentService>();
        services.AddScoped<DeviceAuthenticator>();
        services.AddScoped<CheckInService>();
        services.AddScoped<SigningKeyService>();
        services.AddScoped<PolicyReleaseService>();
        services.AddScoped<CommandService>();
        services.AddScoped<AuditQuery>();
        services.AddScoped<AdminQueries>();
        services.AddHostedService<RetentionJob>();
        AddAdminSignIn(services, options);
        AddWebScreens(services);

        builder.WebHost.ConfigureKestrel(kestrel =>
        {
            kestrel.AddServerHeader = false;
            kestrel.ListenAnyIP(options.AgentApi.Port, listen => listen.UseHttps(https =>
            {
                var certificate = listen.ApplicationServices.GetRequiredService<ServerCertificate>();
                var issuer = listen.ApplicationServices.GetRequiredService<IDeviceCertificateIssuer>();
                var time = listen.ApplicationServices.GetRequiredService<TimeProvider>();
                https.ServerCertificate = certificate.Certificate;
                https.ClientCertificateMode = ClientCertificateMode.AllowCertificate;

                // 등록 요청은 인증서 없이 오고, 인증서를 낸 연결은 이 서버의 장치 CA가 발급한 것만 받는다.
                // 장치·폐기 확인은 요청마다 DeviceAuthenticator가 한다.
                https.ClientCertificateValidation = (cert, _, _) => issuer.Validate(cert, time.GetUtcNow());
            }));
            kestrel.ListenAnyIP(options.AdminSite.Port, listen => listen.UseHttps(https =>
                https.ServerCertificate = listen.ApplicationServices.GetRequiredService<ServerCertificate>().Certificate));
        });

        return builder;
    }

    /// <summary>앱을 만든다. <paramref name="first"/>는 테스트가 연결 정보를 채우는 자리다.</summary>
    public static WebApplication Build(WebApplicationBuilder builder, Action<IApplicationBuilder>? first = null)
    {
        ArgumentNullException.ThrowIfNull(builder);
        var app = builder.Build();
        first?.Invoke(app);
        app.UseMiddleware<PortRoles>();
        app.UseAuthentication();
        app.UseAuthorization();
        app.UseAntiforgery();
        app.MapAgentApi();

        // 웹 화면의 스크립트(_framework/blazor.web.js). 빌드·게시 때 만들어지는 목록이 있으면 그것으로, 없으면 wwwroot에서.
        var assets = Path.Combine(AppContext.BaseDirectory, "NetSteer.Server.staticwebassets.endpoints.json");
        if (File.Exists(assets))
        {
            app.MapStaticAssets(assets);
        }
        else
        {
            app.UseStaticFiles();
        }

        app.MapAdminWeb();
        app.MapRazorComponents<Web.App>().AddInteractiveServerRenderMode();
        return app;
    }

    /// <summary>데이터베이스를 최신 구조로 올리고, 장치 CA와 서버 인증서를 준비하고, 서버 확인 값을 로그에 남긴다.</summary>
    public static async Task InitializeAsync(WebApplication app, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(app);
        await using (var scope = app.Services.CreateAsyncScope())
        {
            await scope.ServiceProvider.GetRequiredService<ServerDb>().Database.MigrateAsync(cancellationToken).ConfigureAwait(false);
            var roles = scope.ServiceProvider.GetRequiredService<RoleManager<IdentityRole>>();
            foreach (var role in new[] { Roles.Admin, Roles.Viewer })
            {
                if (!await roles.RoleExistsAsync(role).ConfigureAwait(false))
                {
                    await UserAdminService.SucceedOrThrow(roles.CreateAsync(new IdentityRole(role))).ConfigureAwait(false);
                }
            }
        }

        await app.Services.GetRequiredService<FirstAdminSetup>().PrepareAsync(cancellationToken).ConfigureAwait(false);

        _ = app.Services.GetRequiredService<IDeviceCertificateIssuer>();
        var certificate = app.Services.GetRequiredService<ServerCertificate>();
        var logger = app.Services.GetRequiredService<ILoggerFactory>().CreateLogger("NetSteer.Server");
        if (certificate.SelfSigned)
        {
            LogSelfSigned(logger, certificate.Fingerprint);
        }
        else
        {
            LogConfigured(logger, certificate.Fingerprint);
        }
    }

    /// <summary>
    /// 관리 화면 로그인(설계 "웹 화면 보호"): 계정 + TOTP, 쿠키 HttpOnly·Secure·SameSite=Strict, 위조 방지 토큰,
    /// 30분 유휴 로그아웃, 5회 실패 시 15분 잠금(LoginService가 서버 시계로 계산), 비활성화하면 1분 안에 쿠키가 끊긴다.
    /// </summary>
    private static void AddAdminSignIn(IServiceCollection services, ServerOptions options)
    {
        services.AddIdentity<AdminUser, IdentityRole>(o =>
            {
                o.Password.RequiredLength = UserAdminService.MinPasswordLength;
                o.Password.RequiredUniqueChars = 4;
                o.Password.RequireDigit = false;
                o.Password.RequireLowercase = false;
                o.Password.RequireUppercase = false;
                o.Password.RequireNonAlphanumeric = false;
                o.Lockout.AllowedForNewUsers = true;
                o.Lockout.MaxFailedAccessAttempts = LoginService.MaxFailures;
                o.Lockout.DefaultLockoutTimeSpan = LoginService.LockoutTime;
                o.User.RequireUniqueEmail = false;
                o.SignIn.RequireConfirmedAccount = false;
            })
            .AddEntityFrameworkStores<ServerDb>()
            .AddUserStore<ProtectedUserStore>();

        services.ConfigureApplicationCookie(o =>
        {
            o.Cookie.Name = AuthCookie;
            o.Cookie.HttpOnly = true;
            o.Cookie.SecurePolicy = CookieSecurePolicy.Always;
            o.Cookie.SameSite = SameSiteMode.Strict;
            o.ExpireTimeSpan = IdleTimeout(options);
            o.SlidingExpiration = true;
            o.LoginPath = "/login";
            o.LogoutPath = "/logout";
            o.AccessDeniedPath = "/denied";
        });
        services.Configure<SecurityStampValidatorOptions>(o => o.ValidationInterval = TimeSpan.FromMinutes(1));
        services.AddAntiforgery(o =>
        {
            o.Cookie.Name = "NetSteer.Antiforgery";
            o.Cookie.HttpOnly = true;
            o.Cookie.SecurePolicy = CookieSecurePolicy.Always;
            o.Cookie.SameSite = SameSiteMode.Strict;
        });
        services.AddAuthorizationBuilder().AddPolicy(AdminPolicy, p => p.RequireRole(Roles.Admin));

        services.AddScoped<LoginService>();
        services.AddScoped<StepUpVerifier>();
        services.AddScoped<UserAdminService>();
        services.AddScoped<AdminActions>();
        services.AddSingleton<FirstAdminSetup>();
    }

    /// <summary>
    /// 웹 화면(Blazor, 대화형 서버 렌더링). 로그인·첫 설정 화면만 정적 렌더링이다(쿠키를 다룬다).
    /// 열린 화면은 1분마다 계정을 다시 확인하고 30분 동안 입력이 없으면 로그아웃한다.
    /// </summary>
    private static void AddWebScreens(IServiceCollection services)
    {
        services.AddRazorComponents().AddInteractiveServerComponents();
        services.AddCascadingAuthenticationState();
        services.AddScoped<ActorResolver>();
        services.AddScoped<CircuitIdleTracker>();
        services.AddScoped<CircuitHandler>(sp => sp.GetRequiredService<CircuitIdleTracker>());
        services.AddScoped<AuthenticationStateProvider, AdminAuthenticationStateProvider>();
    }

    /// <summary>유휴 로그아웃 시간(5~30분, 설계는 30분).</summary>
    public static int IdleMinutes(ServerOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        return Math.Clamp(options.IdleLogoutMinutes, 5, 30);
    }

    public static TimeSpan IdleTimeout(ServerOptions options) => TimeSpan.FromMinutes(IdleMinutes(options));

    public const string AuthCookie = "NetSteer.Auth";
    public const string AdminPolicy = "admin";

    [LoggerMessage(Level = LogLevel.Warning, Message = "자체 서명 서버 인증서를 씁니다. PC 설치(MSI)에 넣을 서버 확인 값(공개 키 SHA-256): {Fingerprint}")]
    private static partial void LogSelfSigned(ILogger logger, string fingerprint);

    [LoggerMessage(Level = LogLevel.Information, Message = "설정한 서버 인증서를 씁니다. 공개 키 SHA-256: {Fingerprint}")]
    private static partial void LogConfigured(ILogger logger, string fingerprint);
}

/// <summary>데이터 폴더 위치.</summary>
public sealed record ServerPaths(string DataDirectory);
