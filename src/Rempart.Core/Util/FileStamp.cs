using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Rempart.Core.Util;

/// <summary>
/// Carte d'identité d'un fichier : taille, date d'écriture, date de CHANGEMENT (tenue par NTFS, un programme ne la retouche pas
/// comme la date d'écriture) et numéro interne. Sert aux caches : un fichier remplacé à l'identique « en apparence » (même
/// taille, même date) est reconnu comme différent.
/// </summary>
public readonly record struct FileStamp(long Size, long LastWrite, long Change, long FileId, uint Volume)
{
    public static bool TryGet(string path, out FileStamp stamp)
    {
        stamp = default;
        try
        {
            // Droits « attributs seulement » : jamais bloquant, ne force pas le téléchargement d'un fichier cloud.
            using var handle = CreateFileW(path, 0x80, 7, IntPtr.Zero, 3, 0x02000000, IntPtr.Zero);
            if (handle.IsInvalid || !GetFileInformationByHandle(handle, out var info))
            {
                return false;
            }

            long change = GetFileInformationByHandleEx(handle, 0, out BasicInfo basic, 40) ? basic.ChangeTime : 0;
            stamp = new FileStamp(
                ((long)info.SizeHigh << 32) | info.SizeLow,
                ((long)info.WriteHigh << 32) | info.WriteLow,
                change,
                ((long)info.IndexHigh << 32) | info.IndexLow,
                info.Volume);
            return true;
        }
        catch
        {
            return false;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ByHandleInfo
    {
        public uint Attributes;
        public uint CreateLow;
        public uint CreateHigh;
        public uint AccessLow;
        public uint AccessHigh;
        public uint WriteLow;
        public uint WriteHigh;
        public uint Volume;
        public uint SizeHigh;
        public uint SizeLow;
        public uint Links;
        public uint IndexHigh;
        public uint IndexLow;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct BasicInfo
    {
        public long CreationTime;
        public long LastAccessTime;
        public long LastWriteTime;
        public long ChangeTime;
        public uint Attributes;
        private readonly uint _padding;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(string path, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandle(SafeFileHandle handle, out ByHandleInfo info);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandleEx(SafeFileHandle handle, int infoClass, out BasicInfo info, uint size);
}