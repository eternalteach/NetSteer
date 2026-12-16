using System.Text.Json;
using NetSteer.Core.Configuration;

namespace NetSteer.Platform.Windows;

/// <summary>
/// 방화벽 설명이나 NRPT 설명에 항목 JSON을 넣는다. Windows 방화벽은 저장 형식에서 | 를 구분자로 써서
/// 이 문자가 들어간 값을 거부하므로 \u007C로 바꾼다. JSON에서 | 는 문자열 안에만 나오므로 그대로 유효한 JSON이다.
/// </summary>
internal static class StoredJson
{
    public static string Write<T>(T item) =>
        JsonSerializer.Serialize(item, ConfigSerializer.Options).Replace("|", "\\u007C", StringComparison.Ordinal);
}
