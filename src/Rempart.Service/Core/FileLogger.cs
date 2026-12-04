using System.Collections.Concurrent;
using System.Text;
using Microsoft.Extensions.Logging;

namespace Rempart.Service.Core;

/// <summary>Journal technique local (C:\ProgramData\Rempart\Logs\service-AAAAMMJJ.log), rotation quotidienne, 14 jours conservés.</summary>
public sealed class FileLoggerProvider : ILoggerProvider
{
    private readonly string _directory;
    private readonly BlockingCollection<string> _queue = new(10_000);
    private readonly Thread _writer;

    public FileLoggerProvider(string directory)
    {
        _directory = directory;
        Directory.CreateDirectory(directory);
        try
        {
            foreach (var file in Directory.EnumerateFiles(directory, "service-*.log"))
            {
                if (File.GetLastWriteTimeUtc(file) < DateTime.UtcNow.AddDays(-14))
                {
                    File.Delete(file);
                }
            }
        }
        catch
        {
            // ignoré
        }

        _writer = new Thread(WriteLoop) { IsBackground = true, Name = "Rempart Log" };
        _writer.Start();
    }

    public ILogger CreateLogger(string categoryName) => new FileLogger(this, categoryName);

    internal void Enqueue(string line) => _queue.TryAdd(line);

    private void WriteLoop()
    {
        foreach (string line in _queue.GetConsumingEnumerable())
        {
            try
            {
                var sb = new StringBuilder(line).AppendLine();
                while (_queue.TryTake(out string? more))
                {
                    sb.AppendLine(more);
                }

                File.AppendAllText(Path.Combine(_directory, $"service-{DateTime.Now:yyyyMMdd}.log"), sb.ToString());
            }
            catch
            {
                // Journal non critique
            }
        }
    }

    public void Dispose()
    {
        _queue.CompleteAdding();
        _writer.Join(TimeSpan.FromSeconds(2));
    }

    private sealed class FileLogger : ILogger
    {
        private readonly FileLoggerProvider _provider;
        private readonly string _category;

        public FileLogger(FileLoggerProvider provider, string category)
        {
            _provider = provider;
            int dot = category.LastIndexOf('.');
            _category = dot >= 0 ? category[(dot + 1)..] : category;
        }

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => logLevel >= LogLevel.Information;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            if (!IsEnabled(logLevel))
            {
                return;
            }

            string level = logLevel switch
            {
                LogLevel.Information => "INFO",
                LogLevel.Warning => "WARN",
                LogLevel.Error => "ERREUR",
                LogLevel.Critical => "CRITIQUE",
                _ => logLevel.ToString().ToUpperInvariant()
            };
            string line = $"{DateTime.Now:yyyy-MM-dd HH:mm:ss.fff} [{level}] {_category} : {formatter(state, exception)}";
            if (exception is not null)
            {
                line += Environment.NewLine + "    " + exception.GetType().Name + " : " + exception.Message;
            }

            _provider.Enqueue(line);
        }
    }
}
