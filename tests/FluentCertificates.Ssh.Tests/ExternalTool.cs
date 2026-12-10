using System.Diagnostics;

namespace FluentCertificates;

/// <summary>Finds and runs command line tools such as <c>ssh-keygen</c>, <c>openssl</c> and <c>docker</c> for interop tests.</summary>
internal static class ExternalTool
{
    /// <summary>Runs a tool, failing rather than hanging if it does not finish within 30 seconds.</summary>
    public static Task<(int ExitCode, string Output, string Error)> RunAsync(string path, string? standardInput, params string[] arguments)
        => RunAsync(path, TimeSpan.FromSeconds(30), standardInput, arguments);


    /// <summary>
    /// Runs a tool, failing rather than hanging if it does not finish within <paramref name="limit"/>. The
    /// limit covers writing <paramref name="standardInput"/> as well as waiting for the tool to exit.
    /// </summary>
    public static async Task<(int ExitCode, string Output, string Error)> RunAsync(string path, TimeSpan limit, string? standardInput, params string[] arguments)
    {
        var start = new ProcessStartInfo(path) {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false
        };
        foreach (var argument in arguments) {
            start.ArgumentList.Add(argument);
        }

        using var process = Process.Start(start)!;
        using var timeout = new CancellationTokenSource(limit);
        try {
            var output = process.StandardOutput.ReadToEndAsync(timeout.Token);
            var error = process.StandardError.ReadToEndAsync(timeout.Token);

            //A tool that never reads its input would block the write and the close, so neither runs on this thread
            var input = Task.Run(async () => {
                if (standardInput != null) {
                    await process.StandardInput.WriteAsync(standardInput);
                }
                process.StandardInput.Close();
            });
            await input.WaitAsync(timeout.Token);

            await process.WaitForExitAsync(timeout.Token);
            return (process.ExitCode, await output, await error);

        } catch (OperationCanceledException) {
            process.Kill(entireProcessTree: true);
            throw new TimeoutException($"{path} {String.Join(' ', arguments)} did not finish within {limit}");
        }
    }


    /// <summary>Finds a tool on <c>PATH</c>, returning <see langword="null"/> if it is not there.</summary>
    public static string? FindOnPath(string tool)
    {
        var names = OperatingSystem.IsWindows() ? new[] { tool + ".exe" } : [tool];
        var directories = (Environment.GetEnvironmentVariable("PATH") ?? "").Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries);

        return directories
            .SelectMany(directory => names.Select(name => Path.Combine(directory, name)))
            .FirstOrDefault(File.Exists);
    }
}
