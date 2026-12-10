using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;

namespace Rempart.Setup.Engine;

/// <summary>
/// Lance l'interface de Rempart SANS les droits administrateur de l'installateur, avec les droits de la session de
/// l'utilisateur (ceux de l'Explorateur), comme le ferait un double-clic. L'interface de Rempart doit toujours tourner sans
/// privilèges : toute action sensible passe par le service.
/// </summary>
internal static class DesktopLauncher
{
    public static void Launch(string exe, string arguments, SetupLog log)
    {
        try
        {
            if (LaunchWithShellToken(exe, arguments))
            {
                log.Info($"Interface lancée sans privilèges : {Path.GetFileName(exe)} {arguments}".TrimEnd());
                return;
            }
        }
        catch (Exception ex)
        {
            log.Warn($"Lancement par la session de l'Explorateur impossible : {ex.Message}");
        }

        // Repli : l'Explorateur ouvre le programme lui-même (sans argument possible).
        try
        {
            Process.Start(new ProcessStartInfo("explorer.exe", $"\"{exe}\"") { UseShellExecute = false })?.Dispose();
            log.Info("Interface lancée par l'Explorateur.");
        }
        catch (Exception ex)
        {
            log.Warn($"Interface non lancée : {ex.Message}");
        }
    }

    private static bool LaunchWithShellToken(string exe, string arguments)
    {
        IntPtr shell = GetShellWindow();
        if (shell == IntPtr.Zero)
        {
            return false;
        }

        GetWindowThreadProcessId(shell, out int pid);
        IntPtr process = OpenProcess(ProcessQueryInformation, false, pid);
        if (process == IntPtr.Zero)
        {
            return false;
        }

        IntPtr token = IntPtr.Zero, primary = IntPtr.Zero;
        try
        {
            if (!OpenProcessToken(process, TokenDuplicate, out token))
            {
                return false;
            }

            const uint access = TokenQuery | TokenAssignPrimary | TokenDuplicate | TokenAdjustDefault | TokenAdjustSessionId;
            if (!DuplicateTokenEx(token, access, IntPtr.Zero, 2 /* SecurityImpersonation */, 1 /* TokenPrimary */, out primary))
            {
                return false;
            }

            var startup = new StartupInfo { cb = Marshal.SizeOf<StartupInfo>() };
            string commandLine = $"\"{exe}\" {arguments}".TrimEnd();
            if (!CreateProcessWithTokenW(primary, 0, exe, new System.Text.StringBuilder(commandLine), 0, IntPtr.Zero, Path.GetDirectoryName(exe)!, ref startup, out var info))
            {
                return false;
            }

            CloseHandle(info.hThread);
            CloseHandle(info.hProcess);
            return true;
        }
        finally
        {
            if (primary != IntPtr.Zero) CloseHandle(primary);
            if (token != IntPtr.Zero) CloseHandle(token);
            CloseHandle(process);
        }
    }

    private const uint ProcessQueryInformation = 0x0400;
    private const uint TokenAssignPrimary = 0x0001;
    private const uint TokenDuplicate = 0x0002;
    private const uint TokenQuery = 0x0008;
    private const uint TokenAdjustDefault = 0x0080;
    private const uint TokenAdjustSessionId = 0x0100;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct StartupInfo
    {
        public int cb;
        public string? lpReserved, lpDesktop, lpTitle;
        public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
        public short wShowWindow, cbReserved2;
        public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessInformation
    {
        public IntPtr hProcess, hThread;
        public int dwProcessId, dwThreadId;
    }

    [DllImport("user32.dll")]
    private static extern IntPtr GetShellWindow();

    [DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(IntPtr hwnd, out int processId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool DuplicateTokenEx(IntPtr existing, uint access, IntPtr attributes, int impersonationLevel, int tokenType, out IntPtr newToken);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CreateProcessWithTokenW(IntPtr token, int logonFlags, string applicationName, System.Text.StringBuilder commandLine, int creationFlags,
        IntPtr environment, string currentDirectory, ref StartupInfo startupInfo, out ProcessInformation processInformation);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr handle);
}
