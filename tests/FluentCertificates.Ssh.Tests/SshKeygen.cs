using System.Diagnostics;

namespace FluentCertificates;

/// <summary>Runs OpenSSH's <c>ssh-keygen</c>, found on <c>PATH</c>, for interop tests.</summary>
internal static class SshKeygen
{
    /// <summary>The full path to <c>ssh-keygen</c>, or <see langword="null"/> if it is not on <c>PATH</c>.</summary>
    public static string? Path { get; } = FindOnPath("ssh-keygen");


    /// <summary>Runs <c>ssh-keygen</c>, failing rather than hanging if it does not finish within 30 seconds.</summary>
    public static Task<(int ExitCode, string Output, string Error)> RunAsync(string? standardInput, params string[] arguments)
        => RunToolAsync(Path ?? throw new InvalidOperationException("ssh-keygen is not on PATH"), standardInput, arguments);


    /// <summary>Runs a tool, failing rather than hanging if it does not finish within 30 seconds.</summary>
    public static Task<(int ExitCode, string Output, string Error)> RunToolAsync(string path, string? standardInput, params string[] arguments)
        => RunToolAsync(path, TimeSpan.FromSeconds(30), standardInput, arguments);


    /// <summary>Runs a tool, failing rather than hanging if it does not finish within <paramref name="limit"/>.</summary>
    public static async Task<(int ExitCode, string Output, string Error)> RunToolAsync(string path, TimeSpan limit, string? standardInput, params string[] arguments)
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
            if (standardInput != null) {
                await process.StandardInput.WriteAsync(standardInput);
            }
            process.StandardInput.Close();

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
        var directories = (Environment.GetEnvironmentVariable("PATH") ?? "").Split(System.IO.Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries);

        return directories
            .SelectMany(directory => names.Select(name => System.IO.Path.Combine(directory, name)))
            .FirstOrDefault(File.Exists);
    }
}


/// <summary>
/// Skips a test when <c>ssh-keygen</c> is not on <c>PATH</c>. The test reports as skipped, never as passed.
/// </summary>
[AttributeUsage(AttributeTargets.Class | AttributeTargets.Method)]
public sealed class SkipUnlessSshKeygenAvailableAttribute() : SkipAttribute("ssh-keygen was not found on PATH")
{
    /// <inheritdoc />
    public override Task<bool> ShouldSkip(TestRegisteredContext context)
        => Task.FromResult(SshKeygen.Path == null);
}
