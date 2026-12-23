using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Rempart.Core.Native;

/// <summary>
/// Protège la fenêtre de Rempart des autres programmes du même utilisateur : sans cela, un virus sans aucun droit particulier pourrait
/// glisser son code dans Rempart.exe et parler au service à la place de l'utilisateur.
/// </summary>
public static class InterfaceGuard
{
    /// <summary>
    /// À appeler dès le démarrage de l'interface : les autres programmes peuvent encore la fermer et la lire (lecteurs d'écran), plus la
    /// modifier ; Windows n'y charge plus de bibliothèque imposée par un « crochet » global, ni venue d'un autre ordinateur.
    /// </summary>
    public static bool Apply()
    {
        // Lire (0x410), attendre et fermer (0x100001), informations limitées (0x1000). Le propriétaire perd ses droits implicites.
        const string sddl = "D:P(A;;0x1FFFFF;;;SY)(A;;0x101411;;;BA)(A;;0x101411;;;AU)(D;;WDWO;;;OW)";
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, out IntPtr descriptor, out _))
        {
            return false;
        }

        bool ok = SetKernelObjectSecurity(GetCurrentProcess(), 0x4, descriptor);
        LocalFree(descriptor);
        uint extension = 1;
        SetProcessMitigationPolicy(6, ref extension, 4);
        uint images = 0x3;
        SetProcessMitigationPolicy(10, ref images, 4);
        return ok;
    }

    /// <summary>Programme qui tient l'autre bout du canal de contrôle, côté service (null : illisible).</summary>
    public static string? PipeServerImage(SafePipeHandle pipe, out int pid)
    {
        pid = 0;
        if (!GetNamedPipeServerProcessId(pipe, out uint owner) || owner == 0)
        {
            return null;
        }

        pid = (int)owner;
        IntPtr process = OpenProcess(0x1000, false, pid);
        if (process == IntPtr.Zero)
        {
            return null;
        }

        try
        {
            var name = new StringBuilder(1024);
            int size = name.Capacity;
            return QueryFullProcessImageNameW(process, 0, name, ref size) ? name.ToString() : null;
        }
        finally
        {
            CloseHandle(process);
        }
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint pid);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryFullProcessImageNameW(IntPtr process, uint flags, StringBuilder name, ref int size);

    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr handle);

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr memory);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetProcessMitigationPolicy(int policy, ref uint flags, nuint size);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string sddl, uint revision, out IntPtr descriptor, out uint size);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool SetKernelObjectSecurity(IntPtr handle, uint information, IntPtr descriptor);
}
