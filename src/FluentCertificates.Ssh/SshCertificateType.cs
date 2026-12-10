namespace FluentCertificates;

/// <summary>Whether an OpenSSH certificate identifies a user or a host.</summary>
public enum SshCertificateType : uint
{
    /// <summary>A user certificate, presented by a client to <c>sshd</c>.</summary>
    User = 1,

    /// <summary>A host certificate, presented by <c>sshd</c> to a client.</summary>
    Host = 2
}
