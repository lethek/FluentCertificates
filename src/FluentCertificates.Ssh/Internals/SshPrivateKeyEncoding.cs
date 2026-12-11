using System.Numerics;
using System.Security.Cryptography;

using NSecAlgorithm = NSec.Cryptography.SignatureAlgorithm;
using NSecKey = NSec.Cryptography.Key;
using NSecKeyBlobFormat = NSec.Cryptography.KeyBlobFormat;
using NSecKeyCreationParameters = NSec.Cryptography.KeyCreationParameters;


namespace FluentCertificates;

/// <summary>
/// Each SSH key type's private key, as OpenSSH's private key format and <c>ssh-agent</c> carry it: the key
/// type as a string, then fields that depend on the type. One method pair per key type.
/// </summary>
/// <remarks>
/// The layouts are those of <c>sshkey_private_serialize</c> in OpenSSH's <c>sshkey.c</c>, and of
/// <c>ssh_rsa_serialize_private</c>, <c>ssh_ecdsa_serialize_private</c> and
/// <c>ssh_ed25519_serialize_private</c> in <c>ssh-rsa.c</c>, <c>ssh-ecdsa.c</c> and <c>ssh-ed25519.c</c>.
/// </remarks>
internal static class SshPrivateKeyEncoding
{
    /// <summary>Writes the key type and private key.</summary>
    /// <exception cref="NotSupportedException">Thrown for a key type with no encoding here.</exception>
    /// <exception cref="ObjectDisposedException">Thrown when <paramref name="key"/> has been disposed.</exception>
    public static void WritePrivateKey(SshWriter writer, SshKey key)
    {
        writer.WriteString(key.PublicKey.KeyType);
        switch (key.WrappedKey) {
            case CertificateKey { AsAsymmetricAlgorithm: RSA rsa }:
                WriteRsa(writer, rsa);
                break;

            case CertificateKey { AsAsymmetricAlgorithm: ECDsa ecdsa }:
                WriteEcdsa(writer, ecdsa, SshKeyTypes.GetCurve(key.PublicKey.KeyType));
                break;

            case NSecKey ed25519:
                WriteEd25519(writer, ed25519);
                break;

            case SshMLDsa44Ed25519Key hybrid:
                WriteMLDsa44Ed25519(writer, hybrid);
                break;

            default:
                //Unreachable: SshKey wraps only the key kinds above
                throw new NotSupportedException($"A {key.PublicKey.KeyType} private key cannot be written in OpenSSH's private key format");
        }
    }


    /// <summary>Reads a key type and private key, returning a new key the caller owns.</summary>
    /// <exception cref="FormatException">Thrown when the encoding is malformed.</exception>
    /// <exception cref="CryptographicException">Thrown when the key's values are not a valid key.</exception>
    /// <exception cref="NotSupportedException">Thrown when the key type is not supported.</exception>
    public static SshKey ReadPrivateKey(ref SshReader reader)
    {
        var keyType = reader.ReadUtf8String();
        return keyType switch {
            SshKeyTypes.Rsa => ReadRsa(ref reader),
            SshKeyTypes.NistP256 or SshKeyTypes.NistP384 or SshKeyTypes.NistP521 => ReadEcdsa(ref reader, SshKeyTypes.GetCurve(keyType)),
            SshKeyTypes.Ed25519 => ReadEd25519(ref reader),
            SshKeyTypes.MLDsa44Ed25519 => ReadMLDsa44Ed25519(ref reader),
            _ => throw new NotSupportedException($"SSH key type '{keyType}' is not supported in a private key")
        };
    }


    /// <summary><c>mpint n, mpint e, mpint d, mpint iqmp, mpint p, mpint q</c>.</summary>
    private static void WriteRsa(SshWriter writer, RSA rsa)
    {
        var parameters = rsa.ExportParameters(true);
        try {
            WritePositiveMPInt(writer, parameters.Modulus);
            WritePositiveMPInt(writer, parameters.Exponent);
            WritePositiveMPInt(writer, parameters.D);
            WritePositiveMPInt(writer, parameters.InverseQ);
            WritePositiveMPInt(writer, parameters.P);
            WritePositiveMPInt(writer, parameters.Q);
        } finally {
            ZeroPrivateParameters(parameters);
        }
    }


    private static SshKey ReadRsa(ref SshReader reader)
    {
        var modulus = ReadPositiveMPInt(ref reader);
        var exponent = ReadPositiveMPInt(ref reader);
        var d = ReadPositiveMPInt(ref reader);
        var inverseQ = ReadPositiveMPInt(ref reader);
        var p = ReadPositiveMPInt(ref reader);
        var q = ReadPositiveMPInt(ref reader);

        //.NET wants the CRT exponents too, which OpenSSH leaves out, and every private value at a fixed length
        var half = (modulus.Length + 1) / 2;
        var bigD = ToBigInteger(d);
        var bigP = ToBigInteger(p);
        var bigQ = ToBigInteger(q);
        if (bigP <= 1 || bigQ <= 1 || bigP * bigQ != ToBigInteger(modulus)) {
            throw new CryptographicException("The RSA private key's primes do not multiply to its modulus");
        }

        var parameters = new RSAParameters {
            Modulus = modulus.ToArray(),
            Exponent = exponent.ToArray(),
            D = ToFixedLength(d, modulus.Length),
            P = ToFixedLength(p, half),
            Q = ToFixedLength(q, half),
            DP = ToFixedLength(bigD % (bigP - 1), half),
            DQ = ToFixedLength(bigD % (bigQ - 1), half),
            InverseQ = ToFixedLength(inverseQ, half)
        };
        try {
            return CreateKey(RSA.Create(), rsa => rsa.ImportParameters(parameters));
        } finally {
            ZeroPrivateParameters(parameters);
        }
    }


    /// <summary><c>string curve, string Q, mpint d</c>: the public key's fields, then the private scalar.</summary>
    private static void WriteEcdsa(SshWriter writer, ECDsa ecdsa, SshKeyTypes.Curve curve)
    {
        var parameters = ecdsa.ExportParameters(true);
        try {
            writer.WriteString(curve.Identifier);
            writer.WriteString([0x04, ..parameters.Q.X!, ..parameters.Q.Y!]);
            WritePositiveMPInt(writer, parameters.D);
        } finally {
            CryptographicOperations.ZeroMemory(parameters.D);
        }
    }


    private static SshKey ReadEcdsa(ref SshReader reader, SshKeyTypes.Curve curve)
    {
        if (reader.ReadUtf8String() != curve.Identifier) {
            throw new FormatException($"A {curve.KeyType} private key names a different curve");
        }

        var point = reader.ReadString();
        if (point.Length != 1 + 2 * curve.FieldSize || point[0] != 0x04) {
            throw new FormatException($"A {curve.KeyType} public point is not an uncompressed point on {curve.Identifier}");
        }

        var parameters = new ECParameters {
            Curve = curve.NamedCurve,
            Q = new ECPoint {
                X = point.Slice(1, curve.FieldSize).ToArray(),
                Y = point.Slice(1 + curve.FieldSize, curve.FieldSize).ToArray()
            },
            D = ToFixedLength(ReadPositiveMPInt(ref reader), curve.FieldSize)
        };
        try {
            return CreateKey(ECDsa.Create(), ecdsa => ecdsa.ImportParameters(parameters));
        } finally {
            CryptographicOperations.ZeroMemory(parameters.D);
        }
    }


    /// <summary>
    /// <c>string pk, string sk</c>: the 32-byte public key, then the 64-byte private key, which is the 32-byte
    /// seed followed by the public key again.
    /// </summary>
    private static void WriteEd25519(SshWriter writer, NSecKey key)
    {
        var publicKey = key.PublicKey.Export(NSecKeyBlobFormat.RawPublicKey);
        var seed = key.Export(NSecKeyBlobFormat.RawPrivateKey);
        try {
            writer.WriteString(publicKey);
            writer.WriteUInt32((uint)(seed.Length + publicKey.Length));
            writer.WriteRaw(seed);
            writer.WriteRaw(publicKey);
        } finally {
            CryptographicOperations.ZeroMemory(seed);
        }
    }


    private static SshKey ReadEd25519(ref SshReader reader)
    {
        var publicKey = reader.ReadString();
        var privateKey = reader.ReadString();
        if (publicKey.Length != SshKeyTypes.Ed25519KeySize || privateKey.Length != 2 * SshKeyTypes.Ed25519KeySize) {
            throw new FormatException("An Ed25519 private key is not a 32-byte public key and a 64-byte private key");
        }

        var creation = new NSecKeyCreationParameters { ExportPolicy = SshKey.Ed25519ExportPolicy };
        if (!NSecKey.TryImport(NSecAlgorithm.Ed25519, privateKey[..SshKeyTypes.Ed25519KeySize], NSecKeyBlobFormat.RawPrivateKey, out var key, creation)) {
            throw new CryptographicException("The Ed25519 private key is not well formed");
        }

        var sshKey = new SshKey(key!);
        var derived = key!.PublicKey.Export(NSecKeyBlobFormat.RawPublicKey);
        if (!derived.AsSpan().SequenceEqual(publicKey) || !derived.AsSpan().SequenceEqual(privateKey[SshKeyTypes.Ed25519KeySize..])) {
            sshKey.Dispose();
            throw new CryptographicException("The Ed25519 private key does not match its public key");
        }

        return sshKey;
    }


    /// <summary>
    /// <c>string pk, string sk</c>: the composite public key, then the ML-DSA-44 seed and the Ed25519 seed, as
    /// <c>ssh-mldsa-eddsa.c</c> in OpenSSH lays them out.
    /// </summary>
    private static void WriteMLDsa44Ed25519(SshWriter writer, SshMLDsa44Ed25519Key key)
    {
        var seeds = key.ExportPrivateSeeds();
        try {
            writer.WriteString(key.ExportPublicKey());
            writer.WriteString(seeds);
        } finally {
            CryptographicOperations.ZeroMemory(seeds);
        }
    }


    /// <remarks>OpenSSH loads the seeds without checking them against the stored public key; this does check.</remarks>
    private static SshKey ReadMLDsa44Ed25519(ref SshReader reader)
    {
        var publicKey = reader.ReadString();
        var seeds = reader.ReadString();
        if (publicKey.Length != SshMLDsa44Ed25519Key.PublicKeySize) {
            throw new FormatException($"An {SshKeyTypes.MLDsa44Ed25519} public key must be {SshMLDsa44Ed25519Key.PublicKeySize} bytes");
        }

        var key = SshMLDsa44Ed25519Key.ImportPrivateSeeds(seeds);
        if (!key.ExportPublicKey().AsSpan().SequenceEqual(publicKey)) {
            key.Dispose();
            throw new CryptographicException($"The {SshKeyTypes.MLDsa44Ed25519} private key does not match its public key");
        }

        return new SshKey(key);
    }


    /// <summary>Imports parameters into a new key and wraps it, disposing the key if the import fails.</summary>
    private static SshKey CreateKey<T>(T key, Action<T> import) where T : AsymmetricAlgorithm
    {
        try {
            import(key);
            return new SshKey(new CertificateKey(key));
        } catch {
            key.Dispose();
            throw;
        }
    }


    /// <summary>
    /// Writes a non-negative mpint from its unsigned big-endian magnitude without passing it through a
    /// <see cref="BigInteger"/>, which would leave a copy of a private value that cannot be zeroed.
    /// </summary>
    private static void WritePositiveMPInt(SshWriter writer, ReadOnlySpan<byte> magnitude)
    {
        magnitude = magnitude.TrimStart((byte)0);
        var needsSignByte = !magnitude.IsEmpty && magnitude[0] >= 0x80;
        writer.WriteUInt32((uint)(magnitude.Length + (needsSignByte ? 1 : 0)));
        if (needsSignByte) {
            writer.WriteByte(0);
        }
        writer.WriteRaw(magnitude);
    }


    /// <summary>Reads a non-negative mpint, returning its magnitude without leading zeros.</summary>
    /// <exception cref="FormatException">Thrown when the value is negative.</exception>
    private static ReadOnlySpan<byte> ReadPositiveMPInt(ref SshReader reader)
    {
        var value = reader.ReadString();
        if (!value.IsEmpty && value[0] >= 0x80) {
            throw new FormatException("A private key holds a negative integer");
        }

        return value.TrimStart((byte)0);
    }


    private static BigInteger ToBigInteger(ReadOnlySpan<byte> magnitude)
        => new(magnitude, isUnsigned: true, isBigEndian: true);


    /// <exception cref="CryptographicException">Thrown when the value is longer than <paramref name="length"/>.</exception>
    private static byte[] ToFixedLength(ReadOnlySpan<byte> magnitude, int length)
    {
        if (magnitude.Length > length) {
            throw new CryptographicException("A private key value is longer than its key size allows");
        }

        var result = new byte[length];
        magnitude.CopyTo(result.AsSpan(length - magnitude.Length));
        return result;
    }


    private static byte[] ToFixedLength(BigInteger value, int length)
    {
        var bytes = value.ToByteArray(isUnsigned: true, isBigEndian: true);
        try {
            return ToFixedLength(bytes, length);
        } finally {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }


    private static void ZeroPrivateParameters(RSAParameters parameters)
    {
        CryptographicOperations.ZeroMemory(parameters.D);
        CryptographicOperations.ZeroMemory(parameters.P);
        CryptographicOperations.ZeroMemory(parameters.Q);
        CryptographicOperations.ZeroMemory(parameters.DP);
        CryptographicOperations.ZeroMemory(parameters.DQ);
        CryptographicOperations.ZeroMemory(parameters.InverseQ);
    }
}
