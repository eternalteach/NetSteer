using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using WixToolset.Dtf.WindowsInstaller;

namespace SetupActions;

/// <summary>
/// MSI 사용자 지정 작업. 하는 일은 설치한 프로그램(NetSteer.Service.exe, NetSteer.Server.exe)을 띄워
/// 설치 값을 표준 입력으로 넘기는 것뿐이다. 검사와 파일 쓰기는 그 프로그램이 한다(.NET 10, 단위 테스트 있음).
/// 등록 토큰·인증서 비밀번호가 명령줄(다른 프로세스가 볼 수 있음)이나 MSI 기록에 남지 않게 한다.
/// </summary>
public static class CustomActions
{
    private const string Exe = "EXE";
    private const string Args = "ARGS";
    private static readonly TimeSpan Timeout = TimeSpan.FromMinutes(5);
    private static readonly char[] PropertySeparator = [';'];
    private static readonly string[] LineBreaks = ["\r\n", "\n"];

    /// <summary>
    /// 즉시 실행. 지연 실행 작업은 MSI 속성을 못 읽으므로 여기서 값을 모아 RunSetup·RunUninstall의 CustomActionData로 넘긴다.
    /// 두 작업은 MSI에서 HideTarget="yes"라 이 값이 기록에 남지 않는다.
    /// MSI가 정하는 속성: NETSTEER_EXE(실행 파일), NETSTEER_SETUP_PROPERTIES(넘길 속성, ;로), NETSTEER_UNINSTALL_ARGS.
    /// </summary>
    [CustomAction]
    public static ActionResult PrepareRun(Session session)
    {
        if (session is null)
        {
            throw new ArgumentNullException(nameof(session));
        }

        var exe = session["NETSTEER_EXE"];
        var setup = new CustomActionData { [Exe] = exe, [Args] = "setup" };
        foreach (var name in session["NETSTEER_SETUP_PROPERTIES"].Split(PropertySeparator, StringSplitOptions.RemoveEmptyEntries))
        {
            setup[name] = session[name];
        }

        setup["ORIGINAL_DATABASE"] = session["OriginalDatabase"];
        session["RunSetup"] = setup.ToString();

        session["RunUninstall"] = new CustomActionData { [Exe] = exe, [Args] = session["NETSTEER_UNINSTALL_ARGS"] }.ToString();
        return ActionResult.Success;
    }

    /// <summary>지연 실행(SYSTEM). ARGS가 setup이면 나머지 값을 JSON으로 표준 입력에 넘긴다.</summary>
    [CustomAction]
    public static ActionResult RunTool(Session session)
    {
        if (session is null)
        {
            throw new ArgumentNullException(nameof(session));
        }

        var data = session.CustomActionData;
        var exe = data[Exe];
        var args = data[Args];
        var input = args == "setup"
            ? Json(data.Keys.Where(k => k != Exe && k != Args).ToDictionary(k => k, k => data[k], StringComparer.Ordinal))
            : null;

        var start = new ProcessStartInfo(exe, args)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = new UTF8Encoding(false),
            StandardErrorEncoding = new UTF8Encoding(false),
            WorkingDirectory = Path.GetDirectoryName(exe),
        };

        session.Log($"NetSteer: {Path.GetFileName(exe)} {args} 실행");
        using var process = Process.Start(start) ?? throw new InvalidOperationException($"{exe}를 시작하지 못함");
        var output = process.StandardOutput.ReadToEndAsync();
        var error = process.StandardError.ReadToEndAsync();
        if (input is not null)
        {
            var bytes = new UTF8Encoding(false).GetBytes(input);
            process.StandardInput.BaseStream.Write(bytes, 0, bytes.Length);
        }

        process.StandardInput.Close();
        if (!process.WaitForExit((int)Timeout.TotalMilliseconds))
        {
            process.Kill();
            Report(session, $"{Path.GetFileName(exe)} {args}이(가) {Timeout.TotalMinutes}분 안에 끝나지 않았습니다.");
            return ActionResult.Failure;
        }

        foreach (var line in Lines(output.Result))
        {
            session.Log("NetSteer: " + line);
        }

        var errors = Lines(error.Result);
        foreach (var line in errors)
        {
            session.Log("NetSteer 오류: " + line);
        }

        if (process.ExitCode == 0)
        {
            return ActionResult.Success;
        }

        Report(session, string.Join(Environment.NewLine, errors.DefaultIfEmpty($"{Path.GetFileName(exe)} {args} 실패(종료 코드 {process.ExitCode})")));
        return ActionResult.Failure;
    }

    /// <summary>설치 창(또는 조용한 설치의 기록)에 이유를 보여준다. 내용에 비밀 값은 없다(프로그램이 넣지 않는다).</summary>
    private static void Report(Session session, string message)
    {
        session.Log("NetSteer: " + message);
        using var record = new Record(0) { FormatString = message.Replace("[", "[\\[]") };
        session.Message(InstallMessage.Error, record);
    }

    private static string[] Lines(string text) =>
        text.Split(LineBreaks, StringSplitOptions.RemoveEmptyEntries);

    /// <summary>문자열만 담은 JSON 객체. 의존성을 늘리지 않으려고 직접 쓴다.</summary>
    internal static string Json(IDictionary<string, string> values)
    {
        var json = new StringBuilder("{");
        var first = true;
        foreach (var pair in values.OrderBy(p => p.Key, StringComparer.Ordinal))
        {
            if (!first)
            {
                json.Append(',');
            }

            first = false;
            Quote(json, pair.Key);
            json.Append(':');
            Quote(json, pair.Value ?? "");
        }

        return json.Append('}').ToString();
    }

    private static void Quote(StringBuilder json, string value)
    {
        json.Append('"');
        foreach (var c in value)
        {
            switch (c)
            {
                case '"':
                    json.Append("\\\"");
                    break;
                case '\\':
                    json.Append("\\\\");
                    break;
                default:
                    if (c < ' ')
                    {
                        json.Append("\\u").Append(((int)c).ToString("x4", CultureInfo.InvariantCulture));
                    }
                    else
                    {
                        json.Append(c);
                    }

                    break;
            }
        }

        json.Append('"');
    }
}
