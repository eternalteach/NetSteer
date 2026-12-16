using System.Buffers.Binary;
using System.Text.Json;
using NetSteer.Core.Configuration;

namespace NetSteer.Service.Pipe;

/// <summary>4바이트 길이(little endian) + UTF-8 JSON. 한 메시지는 1MB까지.</summary>
public static class PipeProtocol
{
    public const int MaxMessageBytes = 1024 * 1024;

    public static async Task WriteAsync<T>(Stream stream, T message, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(stream);
        var body = JsonSerializer.SerializeToUtf8Bytes(message, ConfigSerializer.Options);
        if (body.Length > MaxMessageBytes)
        {
            throw new InvalidDataException($"메시지가 {MaxMessageBytes}바이트를 넘습니다.");
        }

        var header = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(header, body.Length);
        await stream.WriteAsync(header, cancellationToken).ConfigureAwait(false);
        await stream.WriteAsync(body, cancellationToken).ConfigureAwait(false);

        // Flush는 부르지 않는다. Windows 파이프의 Flush(FlushFileBuffers)는 상대가 다 읽을 때까지 막혀,
        // 한쪽이 쓰고 나서 읽는 순서에서 서로 기다린다. 파이프 쓰기는 버퍼 없이 바로 간다.
    }

    /// <summary>상대가 연결을 닫았으면 null.</summary>
    public static async Task<string?> ReadRawAsync(Stream stream, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(stream);
        var header = new byte[4];
        if (!await ReadExactlyOrEndAsync(stream, header, cancellationToken).ConfigureAwait(false))
        {
            return null;
        }

        var length = BinaryPrimitives.ReadInt32LittleEndian(header);
        if (length is < 0 or > MaxMessageBytes)
        {
            throw new InvalidDataException($"메시지 길이 {length}가 허용 범위(0~{MaxMessageBytes})를 벗어났습니다.");
        }

        var body = new byte[length];
        if (!await ReadExactlyOrEndAsync(stream, body, cancellationToken).ConfigureAwait(false))
        {
            throw new EndOfStreamException("메시지 도중 연결이 끊겼습니다.");
        }

        return System.Text.Encoding.UTF8.GetString(body);
    }

    public static async Task<T?> ReadAsync<T>(Stream stream, CancellationToken cancellationToken)
    {
        var raw = await ReadRawAsync(stream, cancellationToken).ConfigureAwait(false);
        return raw is null ? default : JsonSerializer.Deserialize<T>(raw, ConfigSerializer.Options);
    }

    private static async Task<bool> ReadExactlyOrEndAsync(Stream stream, byte[] buffer, CancellationToken cancellationToken)
    {
        var read = 0;
        while (read < buffer.Length)
        {
            var n = await stream.ReadAsync(buffer.AsMemory(read), cancellationToken).ConfigureAwait(false);
            if (n == 0)
            {
                return read == 0 && buffer.Length > 0 ? false : throw new EndOfStreamException("메시지 도중 연결이 끊겼습니다.");
            }

            read += n;
        }

        return true;
    }
}
