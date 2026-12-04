using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Rempart.Core.Util;

/// <summary>Priorité disque d'un fichier ouvert : en priorité basse, Windows sert d'abord tous les autres programmes.</summary>
public static class FileIoPriority
{
    private const int FileIoPriorityHintInfo = 12;
    private const long IoPriorityHintLow = 1;

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetFileInformationByHandle(SafeFileHandle file, int infoClass, ref long info, int size);

    public static bool SetLow(SafeFileHandle file)
    {
        long hint = IoPriorityHintLow; // variable de 8 octets : Windows exige cet alignement
        return SetFileInformationByHandle(file, FileIoPriorityHintInfo, ref hint, sizeof(int));
    }
}
