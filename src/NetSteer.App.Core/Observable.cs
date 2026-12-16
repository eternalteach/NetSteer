using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Windows.Input;
using NetSteer.Service.Pipe;

namespace NetSteer.App.Core;

public abstract class ObservableObject : INotifyPropertyChanged
{
    public event PropertyChangedEventHandler? PropertyChanged;

    protected bool Set<T>(ref T field, T value, [CallerMemberName] string? name = null)
    {
        if (EqualityComparer<T>.Default.Equals(field, value))
        {
            return false;
        }

        field = value;
        Raise(name);
        return true;
    }

    /// <summary>모든 속성이 바뀌었다고 알린다(설정을 다시 읽은 뒤).</summary>
    public void RaiseAll() => Raise(string.Empty);

    protected void Raise([CallerMemberName] string? name = null) => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
}

/// <summary>
/// 서비스를 부르는 화면의 공통 부분. 서비스에 닿지 못하면 화면을 멈추지 않고 Connected=false와 안내 문구를 둔다.
/// </summary>
public abstract class ServiceViewModel(INetSteerClient client) : ObservableObject
{
    private bool _connected = true;
    private bool _busy;
    private string? _message;

    public bool Connected
    {
        get => _connected;
        private set => Set(ref _connected, value);
    }

    public bool Busy
    {
        get => _busy;
        private set => Set(ref _busy, value);
    }

    /// <summary>화면 아래에 보일 마지막 안내(오류 포함).</summary>
    public string? Message
    {
        get => _message;
        protected set => Set(ref _message, value);
    }

    protected INetSteerClient Client => client;

    /// <summary>서비스에 닿지 못하면 null. 서비스가 거절하면 Ok=false인 응답을 그대로 준다.</summary>
    protected async Task<PipeResponse?> CallAsync(PipeRequest request, CancellationToken cancellationToken)
    {
        Busy = true;
        try
        {
            var response = await client.SendAsync(request, cancellationToken).ConfigureAwait(true);
            Connected = true;
            if (!response.Ok)
            {
                Message = response.Error;
            }

            return response;
        }
        catch (ServiceUnavailableException ex)
        {
            Connected = false;
            Message = ex.Message;
            return null;
        }
        finally
        {
            Busy = false;
        }
    }
}

/// <summary>WPF 버튼에 묶는 비동기 명령. 실행 중에는 다시 누를 수 없다.</summary>
public sealed class AsyncCommand(Func<Task> execute, Func<bool>? canExecute = null) : ICommand
{
    private bool _running;

    public event EventHandler? CanExecuteChanged;

    public bool CanExecute(object? parameter) => !_running && (canExecute?.Invoke() ?? true);

    public async void Execute(object? parameter)
    {
        _running = true;
        RaiseCanExecuteChanged();
        try
        {
            await execute().ConfigureAwait(true);
        }
        finally
        {
            _running = false;
            RaiseCanExecuteChanged();
        }
    }

    public void RaiseCanExecuteChanged() => CanExecuteChanged?.Invoke(this, EventArgs.Empty);
}
