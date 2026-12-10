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


/// <summary>
/// The extensions OpenSSH's <c>PROTOCOL.certkeys</c> defines. Each is a flag with no value, and each applies
/// to user certificates only.
/// </summary>
public static class SshCertificateExtensions
{
    /// <summary><c>no-touch-required</c>: a security key need not confirm the user's presence to sign.</summary>
    public const string NoTouchRequired = "no-touch-required";

    /// <summary><c>permit-X11-forwarding</c>: X11 forwarding is allowed.</summary>
    public const string PermitX11Forwarding = "permit-X11-forwarding";

    /// <summary><c>permit-agent-forwarding</c>: <c>ssh-agent</c> forwarding is allowed.</summary>
    public const string PermitAgentForwarding = "permit-agent-forwarding";

    /// <summary><c>permit-port-forwarding</c>: port forwarding is allowed.</summary>
    public const string PermitPortForwarding = "permit-port-forwarding";

    /// <summary><c>permit-pty</c>: a pseudo-terminal may be allocated, as an interactive login needs.</summary>
    public const string PermitPty = "permit-pty";

    /// <summary><c>permit-user-rc</c>: <c>~/.ssh/rc</c> is run at login.</summary>
    public const string PermitUserRc = "permit-user-rc";
}
