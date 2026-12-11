namespace FluentCertificates;

/// <summary>Runs OpenSSH's <c>ssh-keygen</c>, found on <c>PATH</c>, for interop tests.</summary>
internal static class SshKeygen
{
    /// <summary>The full path to <c>ssh-keygen</c>, or <see langword="null"/> if it is not on <c>PATH</c>.</summary>
    public static string? Path { get; } = ExternalTool.FindOnPath("ssh-keygen");


    /// <summary>Runs <c>ssh-keygen</c>, failing rather than hanging if it does not finish within 30 seconds.</summary>
    public static Task<(int ExitCode, string Output, string Error)> RunAsync(string? standardInput, params string[] arguments)
        => ExternalTool.RunAsync(Path ?? throw new InvalidOperationException("ssh-keygen is not on PATH"), standardInput, arguments);


    /// <summary>
    /// Skips the calling test unless <c>ssh-keygen</c> loads a PKCS#8 Ed25519 private key. OpenSSH 9.9 and
    /// later do; 9.7 and earlier, such as Ubuntu 24.04's and the one Windows ships, do not.
    /// </summary>
    public static async Task SkipUnlessLoadsPkcs8Ed25519Async()
    {
        if (!await LoadsPkcs8Ed25519.Value) {
            Skip.Test("ssh-keygen on PATH cannot load a PKCS#8 Ed25519 private key; that needs OpenSSH 9.9 or later (9.8 is untested)");
        }
    }


    /// <summary>Whether <c>ssh-keygen -y</c> loads an Ed25519 key <see cref="SshKey"/> exported as PKCS#8. Probed once.</summary>
    private static readonly Lazy<Task<bool>> LoadsPkcs8Ed25519 = new(async () => {
        if (Path == null) {
            return false;
        }

        using var key = SshKey.Create(SshKeyAlgorithm.Ed25519);
        using var directory = new TemporaryDirectory();
        var path = directory.WritePrivateKey("probe.pem", key.ExportPkcs8PrivateKeyPem());

        //An older ssh-keygen refuses the file outright; a wrong public key is a defect for the test to report, not a reason to skip
        var (exitCode, _, _) = await RunAsync(null, "-y", "-f", path);
        return exitCode == 0;
    });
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
