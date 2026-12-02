using System.Runtime.InteropServices;

namespace NightSend.App;

/// <summary>Keeps the PC from sleeping while a transfer runs. Windows only; elsewhere it does nothing.</summary>
public static class KeepAwake
{
    [DllImport("kernel32.dll")]
    static extern uint SetThreadExecutionState(uint flags);
    const uint CONTINUOUS = 0x80000000, SYSTEM_REQUIRED = 0x00000001;

    public static void Set(bool on)
    {
        if (!OperatingSystem.IsWindows()) return;
        try { SetThreadExecutionState(on ? CONTINUOUS | SYSTEM_REQUIRED : CONTINUOUS); } catch (Exception) { }
    }
}
