using System.Numerics;
using System.Security.Cryptography;
using System.Text;

using NSecAlgorithm = NSec.Cryptography.SignatureAlgorithm;
using NSecKeyBlobFormat = NSec.Cryptography.KeyBlobFormat;
using NSecPublicKey = NSec.Cryptography.PublicKey;


namespace FluentCertificates;

/// <summary>
/// An OpenSSH public key: the key type, the public key blob in SSH wire format, and an optional comment, as
/// they appear on a line of an <c>authorized_keys</c> or <c>.pub</c> file.
/// </summary>
/// <remarks>
/// Supports <c>ssh-rsa</c>, <c>ecdsa-sha2-nistp256</c>, <c>ecdsa-sha2-nistp384</c>,
/// <c>ecdsa-sha2-nistp521</c> and <c>ssh-ed25519</c> keys. The key type <c>ssh-rsa</c> names the key only;
/// signatures by an RSA key use <c>rsa-sha2-256</c> or <c>rsa-sha2-512</c>.
/// </remarks>
public sealed class SshPublicKey
{
    private SshPublicKey(string keyType, byte[] blob, string? comment)
    {
        KeyType = keyType;
        _blob = blob;
        Comment = comment;
    }


    /// <summary>Gets the key type, such as <c>ssh-ed25519</c> or <c>ecdsa-sha2-nistp384</c>.</summary>
    public string KeyType { get; }


    /// <summary>
    /// Gets the comment that followed the key, or <see langword="null"/> if the line had none. An empty
    /// comment is distinct from none: the line it came from ended in a space.
    /// </summary>
    public string? Comment { get; }


    /// <summary>Gets the public key blob in SSH wire format.</summary>
    public ReadOnlyMemory<byte> Blob => _blob;


    /// <summary>
    /// Parses a public key line of the form <c>&lt;type&gt; &lt;base64&gt; [comment]</c>, as written to a
    /// <c>.pub</c> file and read from <c>authorized_keys</c>. A line carrying <c>authorized_keys</c> options
    /// before the key type is not accepted.
    /// </summary>
    /// <param name="line">The line to parse, without its line ending.</param>
    /// <returns>The parsed key. <see cref="ToString"/> reproduces <paramref name="line"/> exactly.</returns>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="line"/> is <see langword="null"/>.</exception>
    /// <exception cref="NotSupportedException">
    /// Thrown when the key type is a certificate or is not one of the supported types.
    /// </exception>
    /// <exception cref="FormatException">
    /// Thrown when the line or its blob is malformed, or the blob's key type differs from the line's.
    /// </exception>
    public static SshPublicKey Parse(string line)
    {
        ArgumentNullException.ThrowIfNull(line);

        var parts = line.Split(' ', 3);
        if (parts.Length < 2 || parts[0].Length == 0 || parts[1].Length == 0) {
            throw new FormatException("An SSH public key line must be '<type> <base64> [comment]'");
        }

        var keyType = parts[0];
        SshKeyTypes.ThrowIfUnsupported(keyType);

        byte[] blob;
        try {
            blob = Convert.FromBase64String(parts[1]);
        } catch (FormatException ex) {
            throw new FormatException("The SSH public key is not valid base64", ex);
        }

        var key = FromBlob(blob, parts.Length == 3 ? parts[2] : null);
        if (key.KeyType != keyType) {
            throw new FormatException($"The line names key type '{keyType}' but its blob holds '{key.KeyType}'");
        }

        return key;
    }


    /// <summary>
    /// Computes the SHA-256 fingerprint in the form OpenSSH displays it: <c>SHA256:</c> followed by the
    /// unpadded base64 digest of the blob.
    /// </summary>
    public string GetFingerprint()
        => "SHA256:" + Convert.ToBase64String(SHA256.HashData(_blob)).TrimEnd('=');


    /// <summary>Verifies an SSH signature blob made by the private half of this key.</summary>
    /// <param name="data">The data that was signed.</param>
    /// <param name="signature">
    /// The signature: its format name followed by the signature itself, each as an SSH string.
    /// </param>
    /// <returns>
    /// <see langword="true"/> if the signature is valid. <see langword="false"/> if it is invalid, malformed,
    /// or in a format other than the one this key type signs with. For an RSA key that means
    /// <c>rsa-sha2-256</c> or <c>rsa-sha2-512</c>; a SHA-1 <c>ssh-rsa</c> signature is never accepted.
    /// </returns>
    /// <exception cref="CryptographicException">Thrown when the platform cannot import this public key.</exception>
    public bool Verify(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
    {
        string format;
        ReadOnlySpan<byte> value;
        try {
            var reader = new SshReader(signature);
            format = reader.ReadUtf8String();
            value = reader.ReadString();
            if (!reader.IsEmpty) {
                return false;
            }
        } catch (FormatException) {
            return false;
        }

        var key = new SshReader(_blob);
        key.ReadString();

        switch (KeyType) {
            case SshKeyTypes.Rsa:
                return VerifyRsa(ref key, format, data, value);

            case SshKeyTypes.Ed25519:
                return format == SshKeyTypes.Ed25519
                    && value.Length == SshKeyTypes.Ed25519SignatureSize
                    && NSecPublicKey.TryImport(NSecAlgorithm.Ed25519, key.ReadString(), NSecKeyBlobFormat.RawPublicKey, out var publicKey)
                    && NSecAlgorithm.Ed25519.Verify(publicKey!, data, value);

            default:
                return format == KeyType && VerifyEcdsa(ref key, SshKeyTypes.GetCurve(KeyType), data, value);
        }
    }


    /// <summary>Formats the key as a <c>.pub</c> line: <c>&lt;type&gt; &lt;base64&gt; [comment]</c>.</summary>
    public override string ToString()
    {
        var builder = new StringBuilder(KeyType).Append(' ').Append(Convert.ToBase64String(_blob));
        if (Comment != null) {
            builder.Append(' ').Append(Comment);
        }

        return builder.ToString();
    }


    /// <summary>Reads a public key blob in SSH wire format, checking that it is well formed.</summary>
    /// <exception cref="NotSupportedException">Thrown when the blob's key type is a certificate or unsupported.</exception>
    /// <exception cref="FormatException">Thrown when the blob is malformed.</exception>
    internal static SshPublicKey FromBlob(byte[] blob, string? comment)
    {
        var reader = new SshReader(blob);
        var keyType = reader.ReadUtf8String();
        SshKeyTypes.ThrowIfUnsupported(keyType);

        switch (keyType) {
            case SshKeyTypes.Rsa:
                if (reader.ReadMPInt().Sign <= 0 || reader.ReadMPInt().Sign <= 0) {
                    throw new FormatException("An RSA public key's exponent and modulus must be positive");
                }
                break;

            case SshKeyTypes.Ed25519:
                if (reader.ReadString().Length != SshKeyTypes.Ed25519KeySize) {
                    throw new FormatException($"An Ed25519 public key must be {SshKeyTypes.Ed25519KeySize} bytes");
                }
                break;

            default:
                var curve = SshKeyTypes.GetCurve(keyType);
                if (reader.ReadUtf8String() != curve.Identifier) {
                    throw new FormatException($"A {keyType} public key must name curve '{curve.Identifier}'");
                }

                var point = reader.ReadString();
                if (point.Length != 1 + 2 * curve.FieldSize || point[0] != 0x04) {
                    throw new FormatException($"A {keyType} public key must be an uncompressed point of {1 + 2 * curve.FieldSize} bytes");
                }
                break;
        }

        if (!reader.IsEmpty) {
            throw new FormatException("The SSH public key blob has trailing data");
        }

        return new SshPublicKey(keyType, blob, comment);
    }


    private static bool VerifyRsa(ref SshReader key, string format, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
    {
        if (SshKeyTypes.GetRsaSignatureHash(format) is not { } hash) {
            return false;
        }

        var exponent = key.ReadMPInt().ToByteArray(isUnsigned: true, isBigEndian: true);
        var modulus = key.ReadMPInt().ToByteArray(isUnsigned: true, isBigEndian: true);
        if (signature.Length > modulus.Length) {
            return false;
        }

        //OpenSSH accepts a signature shorter than the modulus by left-padding it with zeroes, and so does this
        var padded = new byte[modulus.Length];
        signature.CopyTo(padded.AsSpan(modulus.Length - signature.Length));

        using var rsa = RSA.Create();
        rsa.ImportParameters(new RSAParameters { Exponent = exponent, Modulus = modulus });
        return rsa.VerifyData(data, padded, hash, RSASignaturePadding.Pkcs1);
    }


    private static bool VerifyEcdsa(ref SshReader key, SshKeyTypes.Curve curve, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
    {
        var fixedField = new byte[2 * curve.FieldSize];
        try {
            var reader = new SshReader(signature);
            if (!TryWriteFixedField(reader.ReadMPInt(), fixedField.AsSpan(0, curve.FieldSize))
                || !TryWriteFixedField(reader.ReadMPInt(), fixedField.AsSpan(curve.FieldSize))
                || !reader.IsEmpty) {
                return false;
            }
        } catch (FormatException) {
            return false;
        }

        key.ReadString();
        var point = key.ReadString();

        using var ecdsa = ECDsa.Create(new ECParameters {
            Curve = curve.NamedCurve,
            Q = new ECPoint {
                X = point.Slice(1, curve.FieldSize).ToArray(),
                Y = point.Slice(1 + curve.FieldSize).ToArray()
            }
        });
        return ecdsa.VerifyData(data, fixedField, curve.Hash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
    }


    /// <summary>Writes a non-negative integer right-aligned into <paramref name="destination"/>, if it fits.</summary>
    private static bool TryWriteFixedField(BigInteger value, Span<byte> destination)
    {
        if (value.Sign < 0 || value.GetByteCount(isUnsigned: true) > destination.Length) {
            return false;
        }

        destination.Clear();
        var length = value.GetByteCount(isUnsigned: true);
        return value.TryWriteBytes(destination[(destination.Length - length)..], out _, isUnsigned: true, isBigEndian: true);
    }


    private readonly byte[] _blob;
}
