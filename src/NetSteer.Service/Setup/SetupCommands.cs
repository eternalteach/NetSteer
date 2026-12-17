using NetSteer.Platform;
using NetSteer.Service.Agent;

namespace NetSteer.Service.Setup;

/// <summary>설치 명령이 쓰는 것. Windows에서는 Program이 실제 구현을, 테스트는 가짜를 넣는다.</summary>
public sealed record SetupEnvironment(
    ServiceFiles Files,
    Func<PlatformServices> Platform,
    IDeviceIdentity Identity,
    ILocalGroups Groups,
    IFolderAccess Access,
    TextReader Input,
    TextWriter Output,
    TextWriter Error,
    string RecoveryScript);

/// <summary>
/// NetSteer.Service.exe의 설치용 명령. MSI 사용자 지정 작업과 복구 스크립트가 부른다. 서비스를 멈춘 뒤에 부른다.
/// <list type="bullet">
/// <item>setup: 설치 값(JSON)을 표준 입력으로 받아 ProgramData에 쓰고 폴더 권한과 운영자 그룹을 맞춘다. 값은 명령줄로 받지 않는다(다른 프로세스가 볼 수 있음).</item>
/// <item>reset: 기본값으로 복원한다.</item>
/// <item>uninstall [--keep-settings]: 기본값으로 복원하고, 장치 인증서·키와 데이터 폴더를 지운다.</item>
/// </list>
/// 종료 코드: 0 성공, 1 실패, 2 사용법 오류.
/// </summary>
public sealed class SetupCommands(SetupEnvironment env)
{
    public const string OperatorsGroup = "NetSteer Operators";
    public const string OperatorsDescription = "NetSteer 설정을 바꿀 수 있는 사용자(관리자 권한 없이)";
    public static readonly IReadOnlyList<string> Names = ["setup", "reset", "uninstall"];

    private const string Usage = """
        사용법:
          NetSteer.Service.exe setup                       설치 값(JSON)을 표준 입력으로 받는다(MSI가 부름)
          NetSteer.Service.exe reset                       기본값으로 복원(서비스를 멈춘 뒤)
          NetSteer.Service.exe uninstall [--keep-settings] 복원 후 장치 인증서와 데이터를 지움(MSI 제거가 부름)
        """;

    /// <summary>--keep-settings일 때 남기는 것: 설정, 로컬 규칙, 보호 목록, 서명 공개 키, 사내 CA.</summary>
    private static readonly string[] SettingsToKeep = ["config.json", "local.json", "protected.json", "keys", InstallSetup.CaFileName];

    public static bool IsCommand(string[] args) => args is [var first, ..] && Names.Contains(first, StringComparer.OrdinalIgnoreCase);

    public async Task<int> RunAsync(string[] args, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(args);
        switch (args)
        {
            case [var c] when Is(c, "setup"):
                return await SetupAsync(cancellationToken).ConfigureAwait(false);
            case [var c, ..] when Is(c, "setup"):
                // 인수는 그대로 보여주지 않는다. 토큰이 들어 있을 수 있다.
                await env.Error.WriteLineAsync("setup은 값을 명령줄로 받지 않습니다. 설치 값(JSON)을 표준 입력으로 넘기세요.").ConfigureAwait(false);
                return 2;
            case [var c] when Is(c, "reset"):
                return await ResetAsync(cancellationToken).ConfigureAwait(false);
            case [var c] when Is(c, "uninstall"):
                return await UninstallAsync(keepSettings: false, cancellationToken).ConfigureAwait(false);
            case [var c, var keep] when Is(c, "uninstall") && Is(keep, "--keep-settings"):
                return await UninstallAsync(keepSettings: true, cancellationToken).ConfigureAwait(false);
            default:
                await env.Error.WriteLineAsync(Usage).ConfigureAwait(false);
                return 2;
        }
    }

    private static bool Is(string arg, string name) => arg.Equals(name, StringComparison.OrdinalIgnoreCase);

    private async Task<int> SetupAsync(CancellationToken cancellationToken)
    {
        InstallValues values;
        try
        {
            values = InstallValues.FromJson(await env.Input.ReadToEndAsync(cancellationToken).ConfigureAwait(false));
        }
        catch (FormatException ex)
        {
            await env.Error.WriteLineAsync(ex.Message).ConfigureAwait(false);
            return 1;
        }

        await env.Output.WriteLineAsync($"받은 {values}").ConfigureAwait(false);
        var report = new InstallSetup(env.Files, env.Access).Apply(values);
        foreach (var note in report.Notes)
        {
            await env.Output.WriteLineAsync("참고: " + note).ConfigureAwait(false);
        }

        if (!report.Ok)
        {
            foreach (var problem in report.Problems)
            {
                await env.Error.WriteLineAsync("설치 값 오류: " + problem).ConfigureAwait(false);
            }

            return 1;
        }

        Directory.CreateDirectory(env.Files.Root);
        foreach (var rule in DataFolderAccess.Plan(env.Files.Root))
        {
            env.Access.Apply(rule);
        }

        env.Groups.Ensure(OperatorsGroup, OperatorsDescription);
        if (values.Operators.Count > 0)
        {
            env.Groups.AddMembers(OperatorsGroup, values.Operators);
        }

        await env.Output.WriteLineAsync("설치 값을 저장했습니다.").ConfigureAwait(false);
        return 0;
    }

    private async Task<IReadOnlyList<string>> RestoreDefaultsAsync(CancellationToken cancellationToken)
    {
        var files = env.Files;
        var engine = new Engine(env.Platform(), files.LoadConfig, Journal.Open(files.JournalPath), TimeProvider.System, files.LoadProtected());
        return await engine.ResetToDefaultsAsync(cancellationToken).ConfigureAwait(false);
    }

    private async Task<int> ResetAsync(CancellationToken cancellationToken)
    {
        var errors = await RestoreDefaultsAsync(cancellationToken).ConfigureAwait(false);
        foreach (var error in errors)
        {
            await env.Error.WriteLineAsync("복원 실패: " + error).ConfigureAwait(false);
        }

        await env.Output.WriteLineAsync(errors.Count == 0 ? "기본값으로 복원했습니다." : "일부를 복원하지 못했습니다.").ConfigureAwait(false);
        return errors.Count == 0 ? 0 : 1;
    }

    private async Task<int> UninstallAsync(bool keepSettings, CancellationToken cancellationToken)
    {
        var root = env.Files.Root;
        if (!Directory.Exists(root))
        {
            if (!keepSettings)
            {
                env.Groups.Delete(OperatorsGroup);
            }

            await env.Output.WriteLineAsync("지울 데이터가 없습니다.").ConfigureAwait(false);
            return 0;
        }

        var errors = await RestoreDefaultsAsync(cancellationToken).ConfigureAwait(false);
        if (errors.Count > 0)
        {
            // 저널을 지우면 무엇을 되돌릴지 잃는다. 데이터를 남기고 복구 스크립트를 옆에 둔다(프로그램 폴더는 곧 지워진다).
            var script = Path.Combine(root, Path.GetFileName(env.RecoveryScript));
            File.Copy(env.RecoveryScript, script, overwrite: true);
            foreach (var error in errors)
            {
                await env.Error.WriteLineAsync("복원 실패: " + error).ConfigureAwait(false);
            }

            await env.Error.WriteLineAsync($"기본값으로 다 돌리지 못해 {root}를 남겼습니다. 관리자 PowerShell에서 {script}를 실행하세요.").ConfigureAwait(false);
            return 1;
        }

        var identityErrors = RemoveDeviceIdentity();
        foreach (var error in identityErrors)
        {
            await env.Error.WriteLineAsync("장치 인증서 삭제 실패: " + error).ConfigureAwait(false);
        }

        if (keepSettings)
        {
            foreach (var entry in Directory.EnumerateFileSystemEntries(root).Where(e => !SettingsToKeep.Contains(Path.GetFileName(e), StringComparer.OrdinalIgnoreCase)))
            {
                Delete(entry);
            }
        }
        else
        {
            Directory.Delete(root, recursive: true);
            env.Groups.Delete(OperatorsGroup);
        }

        await env.Output.WriteLineAsync(keepSettings ? "기본값으로 복원하고 설정만 남겼습니다." : "기본값으로 복원하고 데이터를 지웠습니다.").ConfigureAwait(false);
        return identityErrors.Count == 0 ? 0 : 1;
    }

    private List<string> RemoveDeviceIdentity()
    {
        var errors = new List<string>();
        var state = new AgentFiles(env.Files.Root).LoadState();
        void Try(string what, Action action)
        {
            try
            {
                action();
            }
            catch (Exception ex) when (ex is System.Security.Cryptography.CryptographicException or InvalidOperationException or UnauthorizedAccessException)
            {
                errors.Add($"{what}: {ex.Message}");
            }
        }

        foreach (var thumbprint in new[] { state.CertificateThumbprint, state.PreviousThumbprint }.OfType<string>())
        {
            Try("인증서 " + thumbprint, () => env.Identity.Remove(thumbprint));
        }

        foreach (var key in new[] { state.KeyName, state.RenewalKeyName, state.PreviousKeyName }.OfType<string>())
        {
            Try("키 " + key, () => env.Identity.DeleteKey(key));
        }

        return errors;
    }

    private static void Delete(string path)
    {
        if (Directory.Exists(path))
        {
            Directory.Delete(path, recursive: true);
        }
        else
        {
            File.Delete(path);
        }
    }
}
