using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Threading.Tasks;
using Rempart.Core.Ipc;

namespace Rempart.UI.Services;

/// <summary>
/// Accord de Windows avant de baisser la protection. L'interface relance Rempart en administrateur (« --autoriser ») : c'est Windows qui
/// pose la question, sur un écran où aucun programme ne peut cliquer à la place de l'utilisateur. L'accord vaut dix minutes, pour cette
/// interface seulement.
/// </summary>
public static class ConsentMode
{
    public const string Option = "--autoriser";

    /// <summary>Pose la question (faux : refusé, ou accord non transmis).</summary>
    public static Task<bool> AskAsync() => Task.Run(() =>
    {
        try
        {
            using var asked = Process.Start(new ProcessStartInfo(Environment.ProcessPath!, $"{Option} {Environment.ProcessId}") { UseShellExecute = true, Verb = "runas" });
            return asked is not null && asked.WaitForExit(120_000) && asked.ExitCode == 0;
        }
        catch (Win32Exception)
        {
            return false; // l'utilisateur a répondu non
        }
    });

    /// <summary>Côté administrateur : transmet l'accord au service. 0 = transmis.</summary>
    public static async Task<int> RunAsync(int asker)
    {
        using var client = new ServiceClient();
        client.Start();
        for (int i = 0; i < 60 && !client.IsConnected; i++)
        {
            await Task.Delay(100);
        }

        try
        {
            return client.IsConnected && await client.RequestAsync<bool>(IpcCommands.CitadelApprove, new CitadelApproveRequest(asker)) ? 0 : 2;
        }
        catch
        {
            return 2;
        }
    }
}
