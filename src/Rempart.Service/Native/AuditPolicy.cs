using System.Runtime.InteropServices;

namespace Rempart.Service.Native;

/// <summary>
/// Stratégie d'audit de Windows. Le journal des refus du pare-feu en dépend : Windows ne signale les paquets refusés par la
/// plateforme de filtrage (événements « classify drop ») que si l'audit « Plateforme de filtrage » est actif en échec.
/// Rempart l'active pendant qu'il tourne et remet la valeur d'origine en s'arrêtant.
/// </summary>
internal static class AuditPolicy
{
    /// <summary>Sous-catégorie « Rejet de paquet par la plateforme de filtrage ».</summary>
    public static readonly Guid PacketDrop = new("0CCE9225-69AE-11D9-BED3-505054503030");

    /// <summary>Sous-catégorie « Connexion de la plateforme de filtrage ».</summary>
    public static readonly Guid Connection = new("0CCE9226-69AE-11D9-BED3-505054503030");

    public const uint Success = 1, Failure = 2, None = 4;

    [StructLayout(LayoutKind.Sequential)]
    private struct AUDIT_POLICY_INFORMATION
    {
        public Guid SubCategory;
        public uint Info;
        public Guid Category;
    }

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.U1)]
    private static extern bool AuditQuerySystemPolicy([In] Guid[] subCategories, uint count, out IntPtr policy);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.U1)]
    private static extern bool AuditSetSystemPolicy([In] AUDIT_POLICY_INFORMATION[] policy, uint count);

    [DllImport("advapi32.dll")]
    private static extern void AuditFree(IntPtr buffer);

    /// <summary>Bits actuels (1 = succès, 2 = échec), ou null si illisible.</summary>
    public static uint? Query(Guid subCategory)
    {
        PrivilegeNative.Enable("SeSecurityPrivilege");
        if (!AuditQuerySystemPolicy(new[] { subCategory }, 1, out IntPtr buffer) || buffer == IntPtr.Zero)
        {
            return null;
        }

        try
        {
            return (uint)Marshal.ReadInt32(buffer, 16) & 3;
        }
        finally
        {
            AuditFree(buffer);
        }
    }

    /// <summary>Remplace les bits (0 = rien) ; vrai si Windows a accepté.</summary>
    public static bool Set(Guid subCategory, uint bits)
    {
        PrivilegeNative.Enable("SeSecurityPrivilege");
        var info = new AUDIT_POLICY_INFORMATION { SubCategory = subCategory, Info = bits == 0 ? None : bits & 3 };
        return AuditSetSystemPolicy(new[] { info }, 1);
    }
}

internal static class PrivilegeNative
{
    [StructLayout(LayoutKind.Sequential, Pack = 4)]
    private struct TokenPrivilege
    {
        public int Count;
        public long Luid;
        public int Attributes;
    }

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr process, int access, out IntPtr token);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool LookupPrivilegeValueW(string? system, string name, out long luid);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool AdjustTokenPrivileges(IntPtr token, bool disableAll, ref TokenPrivilege state, int length, IntPtr previous, IntPtr returned);

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();

    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr handle);

    /// <summary>Active un privilège déjà détenu (SYSTEM / administrateur). Vrai si Windows l'a accordé.</summary>
    public static bool Enable(string name)
    {
        if (!OpenProcessToken(GetCurrentProcess(), 0x28, out IntPtr token)) // TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY
        {
            return false;
        }

        try
        {
            if (!LookupPrivilegeValueW(null, name, out long luid))
            {
                return false;
            }

            var state = new TokenPrivilege { Count = 1, Luid = luid, Attributes = 2 }; // SE_PRIVILEGE_ENABLED
            return AdjustTokenPrivileges(token, false, ref state, 0, IntPtr.Zero, IntPtr.Zero) && Marshal.GetLastWin32Error() == 0;
        }
        finally
        {
            CloseHandle(token);
        }
    }
}
