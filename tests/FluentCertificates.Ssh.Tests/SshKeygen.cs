namespace FluentCertificates;

/// <summary>Runs OpenSSH's <c>ssh-keygen</c>, found on <c>PATH</c>, for interop tests.</summary>
internal static class SshKeygen
{
    /// <summary>The full path to <c>ssh-keygen</c>, or <see langword="null"/> if it is not on <c>PATH</c>.</summary>
    public static string? Path { get; } = ExternalTool.FindOnPath("ssh-keygen");


    /// <summary>Runs <c>ssh-keygen</c>, failing rather than hanging if it does not finish within 30 seconds.</summary>
    public static Task<(int ExitCode, string Output, string Error)> RunAsync(string? standardInput, params string[] arguments)
        => ExternalTool.RunAsync(Path ?? throw new InvalidOperationException("ssh-keygen is not on PATH"), standardInput, arguments);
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
