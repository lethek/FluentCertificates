namespace FluentCertificates;

/// <summary>Runs the <c>openssl</c> command line tool, found on <c>PATH</c>, for interop tests.</summary>
internal static class OpenSsl
{
    /// <summary>The full path to <c>openssl</c>, or <see langword="null"/> if it is not on <c>PATH</c>.</summary>
    public static string? Path { get; } = ExternalTool.FindOnPath("openssl");


    /// <summary>Runs <c>openssl</c>, failing rather than hanging if it does not finish within 30 seconds.</summary>
    public static Task<(int ExitCode, string Output, string Error)> RunAsync(params string[] arguments)
        => ExternalTool.RunAsync(Path ?? throw new InvalidOperationException("openssl is not on PATH"), null, arguments);
}


/// <summary>
/// Skips a test when <c>openssl</c> is not on <c>PATH</c>. The test reports as skipped, never as passed.
/// </summary>
[AttributeUsage(AttributeTargets.Class | AttributeTargets.Method)]
public sealed class SkipUnlessOpenSslAvailableAttribute() : SkipAttribute("openssl was not found on PATH")
{
    /// <inheritdoc />
    public override Task<bool> ShouldSkip(TestRegisteredContext context)
        => Task.FromResult(OpenSsl.Path == null);
}
