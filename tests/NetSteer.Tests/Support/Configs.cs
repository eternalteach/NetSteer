using NetSteer.Core.Configuration;
using NetSteer.Tests.TestData;

namespace NetSteer.Tests.Support;

internal static class Configs
{
    /// <summary>설계 문서의 예시 설정.</summary>
    public static NetSteerConfig Example() => ConfigSerializer.Parse(TestFiles.Read("design-example.json"));
}
