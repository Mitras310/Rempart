using System;
using System.Threading;
using System.Threading.Tasks;
using Rempart.Core.Ipc;
using Rempart.Core.Models;
using Rempart.UI.Views;

namespace Rempart.UI.Services;

/// <summary>
/// « Rempart.exe --maintenance » (lancé en administrateur par l'installateur Rempart-…-Setup.exe, le programme de
/// désinstallation Rempart.Setup.exe, install.ps1, uninstall.ps1 et install-driver.ps1) : demande à
/// l'utilisateur, puis au service, d'ouvrir la forteresse et de s'arrêter proprement.
/// Codes de sortie : 0 = service en cours d'arrêt, 1 = refusé par l'utilisateur, 2 = service injoignable ou refus du service.
/// </summary>
public static class MaintenanceMode
{
    public static async Task<int> RunAsync()
    {
        using var client = new ServiceClient();
        client.Start();
        for (int i = 0; i < 60 && !client.IsConnected; i++)
        {
            await Task.Delay(100);
        }

        if (!client.IsConnected)
        {
            return 2;
        }

        string? problem = null;
        while (true)
        {
            CitadelStatus? status;
            try
            {
                status = await client.RequestAsync<CitadelStatus>(IpcCommands.CitadelGet);
            }
            catch
            {
                return 2;
            }

            bool code = status?.CodeSet == true;
            var window = new CodeWindow("Maintenance de Rempart",
                (problem is null ? "" : problem + "\n\n") +
                "Un programme d'installation ou de désinstallation demande d'arrêter la protection quelques instants.\n\n" +
                "N'acceptez que si c'est VOUS qui venez de lancer l'installateur de Rempart, sa désinstallation " +
                "(Paramètres > Applications), install.ps1, uninstall.ps1 ou install-driver.ps1. " +
                "Sinon, cliquez sur Annuler : un programme essaie peut-être d'éteindre Rempart.",
                "Arrêter la protection", askCurrent: code, askNew: false);
            if (window.ShowDialog() != true)
            {
                return 1;
            }

            try
            {
                await client.RequestAsync<CitadelStatus>(IpcCommands.CitadelMaintenance,
                    new CitadelMaintenanceRequest(true, code ? window.CurrentCode : null, 10, StopService: true));
                return 0;
            }
            catch (InvalidOperationException ex) when (code && client.IsConnected)
            {
                problem = ex.Message;
            }
            catch
            {
                return 2;
            }
        }
    }
}
