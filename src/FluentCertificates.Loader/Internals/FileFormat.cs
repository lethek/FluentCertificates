namespace FluentCertificates.Internals;

/// <summary>What an extension promises. How to read a file is worked out from its content.</summary>
internal enum FileFormat
{
    /// <summary>An extension naming certificates outright, so a file holding none is reported.</summary>
    Certificates,

    /// <summary>An extension that may name a file holding no certificates at all, such as a key.</summary>
    Pem,

    /// <summary>
    /// An extension that promises no certificate, but whose file is still reported if nothing in it is recognised.
    /// </summary>
    Anything
}
