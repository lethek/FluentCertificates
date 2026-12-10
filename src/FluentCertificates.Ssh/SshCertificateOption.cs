using System.Buffers.Binary;
using System.Text;


namespace FluentCertificates;

/// <summary>A critical option or extension as a parsed <see cref="SshCertificate"/> carries it.</summary>
/// <remarks>
/// OpenSSH accepts any bytes in a name and any data, so this exposes both exactly, as <see cref="RawName"/>
/// and <see cref="Data"/>, beside the decoded <see cref="Name"/> and <see cref="Value"/>.
/// </remarks>
public sealed class SshCertificateOption
{
    internal SshCertificateOption(byte[] rawName, byte[] data)
    {
        _rawName = rawName;
        _data = data;
        //Encoding.UTF8 reads an invalid sequence as U+FFFD rather than throwing
        Name = Encoding.UTF8.GetString(rawName);

        if (data.Length >= 4 && BinaryPrimitives.ReadUInt32BigEndian(data) == (uint)(data.Length - 4)) {
            Value = Encoding.UTF8.GetString(data.AsSpan(4));
        }
    }


    /// <summary>
    /// Gets the name, such as <c>force-command</c>. Bytes that are not valid UTF-8 read as U+FFFD, so two
    /// options can share a <see cref="Name"/>; <see cref="RawName"/> tells them apart.
    /// </summary>
    public string Name { get; }


    /// <summary>Gets the name's bytes exactly as the certificate carries them.</summary>
    public ReadOnlyMemory<byte> RawName => _rawName;


    /// <summary>
    /// Gets the option's data exactly as the certificate carries it: empty for a flag, and an SSH string
    /// holding the value for an option such as <c>force-command</c>.
    /// </summary>
    public ReadOnlyMemory<byte> Data => _data;


    /// <summary>
    /// Gets the string <see cref="Data"/> holds when it holds exactly one SSH string, as <c>ssh-keygen</c>
    /// writes a value, or <see langword="null"/> for a flag or data of any other shape. Bytes that are not
    /// valid UTF-8 read as U+FFFD.
    /// </summary>
    public string? Value { get; }


    private readonly byte[] _rawName;
    private readonly byte[] _data;
}
