using QRCoder;

namespace NetSteer.Server.Web;

/// <summary>인증 앱 등록용 QR 코드(SVG). 서버 안에서 만들어 외부 서비스로 비밀이 나가지 않는다.</summary>
public static class QrCode
{
    public static string Svg(string text)
    {
        using var generator = new QRCodeGenerator();
        using var data = generator.CreateQrCode(text, QRCodeGenerator.ECCLevel.M);
        using var svg = new SvgQRCode(data);
        return svg.GetGraphic(4);
    }
}
