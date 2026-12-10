namespace FluentCertificates;

/// <summary>The critical options OpenSSH's <c>PROTOCOL.certkeys</c> defines.</summary>
public static class SshCriticalOptions
{
    /// <summary>
    /// <c>force-command</c>: the command run in place of whatever the user asks for. Its value is the command
    /// line. Only <c>sshd</c> acts on it, so it has no effect in a host certificate.
    /// </summary>
    public const string ForceCommand = "force-command";

    /// <summary>
    /// <c>source-address</c>: the client addresses, in CIDR form and separated by commas, from which the
    /// certificate may be used.
    /// </summary>
    public const string SourceAddress = "source-address";

    /// <summary>
    /// <c>verify-required</c>: a flag requiring a security key to verify the user's presence with, for
    /// example, a PIN. It has no value.
    /// </summary>
    public const string VerifyRequired = "verify-required";
}
