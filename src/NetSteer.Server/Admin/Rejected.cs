namespace NetSteer.Server.Admin;

/// <summary>요청을 받아들이지 않을 때. 메시지는 화면이나 응답에 그대로 보여줄 수 있는 문장이다(비밀 없음).</summary>
public sealed class RejectedException : Exception
{
    public RejectedException()
    {
    }

    public RejectedException(string message)
        : base(message)
    {
    }

    public RejectedException(string message, Exception innerException)
        : base(message, innerException)
    {
    }

    public RejectedException(string message, IReadOnlyList<string> details)
        : base(message) => Details = details;

    public IReadOnlyList<string> Details { get; } = [];
}
