using System.IO;
using System.Windows;
using NetSteer.App.Core;
using NetSteer.Platform.Windows;

namespace NetSteer.App;

/// <summary>정책 편집 모드: 설정 창과 같은 화면으로 정책 본문을 고치고 TPM 키로 서명해 저장한다.</summary>
public partial class PolicyEditWindow : Window
{
    private PolicyEditViewModel _model;

    public PolicyEditWindow(string? file)
    {
        InitializeComponent();
        _model = new PolicyEditViewModel(new TpmSigningKeyStore(), PolicyEditSession.New("default"));
        if (file is not null)
        {
            Open(file);
        }

        DataContext = _model;
    }

    private void Open(string file)
    {
        try
        {
            _model.Open(File.ReadAllText(file));
            DataContext = null;
            DataContext = _model;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Text.Json.JsonException or InvalidDataException)
        {
            MessageBox.Show(this, $"정책 파일을 읽지 못했습니다: {ex.Message}", "NetSteer", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void OnNew(object sender, RoutedEventArgs e)
    {
        _model = new PolicyEditViewModel(new TpmSigningKeyStore(), PolicyEditSession.New(_model.Group));
        DataContext = _model;
    }

    private void OnOpen(object sender, RoutedEventArgs e)
    {
        var dialog = new Microsoft.Win32.OpenFileDialog { Filter = "정책 (*.json)|*.json", Title = "정책 본문이나 서명본 열기" };
        if (dialog.ShowDialog(this) == true)
        {
            Open(dialog.FileName);
        }
    }

    private void OnRefresh(object sender, RoutedEventArgs e) => _model.Refresh();

    private void OnSaveBody(object sender, RoutedEventArgs e)
    {
        var dialog = new Microsoft.Win32.SaveFileDialog { Filter = "정책 본문 (*.json)|*.json", FileName = $"{_model.Group}-v{_model.Version}.body.json" };
        if (dialog.ShowDialog(this) == true)
        {
            File.WriteAllText(dialog.FileName, _model.Session.BodyJson());
        }
    }

    private void OnSign(object sender, RoutedEventArgs e)
    {
        _model.Refresh();
        if (MessageBox.Show(this, "아래 내용으로 서명합니다.\n\n" + string.Join("\n", _model.Summary), "NetSteer 정책 서명", MessageBoxButton.OKCancel, MessageBoxImage.Question) != MessageBoxResult.OK)
        {
            return;
        }

        string? signed;
        try
        {
            signed = _model.Sign();
        }
        catch (System.Security.Cryptography.CryptographicException ex)
        {
            MessageBox.Show(this, $"TPM으로 서명하지 못했습니다: {ex.Message}", "NetSteer", MessageBoxButton.OK, MessageBoxImage.Error);
            return;
        }

        if (signed is null)
        {
            return;
        }

        var dialog = new Microsoft.Win32.SaveFileDialog { Filter = "서명된 정책 (*.json)|*.json", FileName = $"{_model.Group}.json" };
        if (dialog.ShowDialog(this) == true)
        {
            File.WriteAllText(dialog.FileName, signed);
        }
    }
}
