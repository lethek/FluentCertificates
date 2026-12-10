namespace FluentCertificates;

/// <summary>
/// The fields of an OpenSSH certificate, decoded independently of the library by following the layout in
/// OpenSSH's <c>PROTOCOL.certkeys</c>.
/// </summary>
internal sealed record CertificateFields(
    string KeyType,
    byte[] Nonce,
    byte[] PublicKeyBlob,
    ulong Serial,
    uint Type,
    string KeyId,
    string[] Principals,
    ulong ValidAfter,
    ulong ValidBefore,
    (string Name, byte[] Data)[] CriticalOptions,
    (string Name, byte[] Data)[] Extensions,
    byte[] Reserved,
    byte[] SignatureKey,
    byte[] SignedData,
    byte[] Signature)
{
    public static CertificateFields Decode(SshCertificate certificate)
    {
        var data = certificate.RawData.ToArray();
        var reader = new SshReader(data);
        var keyType = reader.ReadUtf8String();
        var nonce = reader.ReadString().ToArray();

        var publicKeyType = keyType[..^"-cert-v01@openssh.com".Length];
        var publicKey = new SshWriter();
        publicKey.WriteString(publicKeyType);
        //RSA carries e and n, ECDSA the curve and point, Ed25519 the key alone
        var fieldCount = publicKeyType == "ssh-ed25519" ? 1 : 2;
        for (var i = 0; i < fieldCount; i++) {
            publicKey.WriteString(reader.ReadString());
        }

        var serial = reader.ReadUInt64();
        var type = reader.ReadUInt32();
        var keyId = reader.ReadUtf8String();
        var principals = ReadStrings(reader.ReadString());
        var validAfter = reader.ReadUInt64();
        var validBefore = reader.ReadUInt64();
        var criticalOptions = ReadOptions(reader.ReadString());
        var extensions = ReadOptions(reader.ReadString());
        var reserved = reader.ReadString().ToArray();
        var signatureKey = reader.ReadString().ToArray();
        var signedLength = data.Length - RemainingLength(reader);
        var signature = reader.ReadString().ToArray();
        if (!reader.IsEmpty) {
            throw new FormatException("The certificate has trailing data");
        }

        return new CertificateFields(
            keyType, nonce, publicKey.GetBytes(), serial, type, keyId, principals, validAfter, validBefore,
            criticalOptions, extensions, reserved, signatureKey, data[..signedLength], signature);
    }


    /// <summary>Reads an SSH string holding a string, as a named option's data does for a value.</summary>
    public static string ReadValue(byte[] data)
    {
        var reader = new SshReader(data);
        var value = reader.ReadUtf8String();
        if (!reader.IsEmpty) {
            throw new FormatException("The option data has trailing bytes");
        }
        return value;
    }


    private static int RemainingLength(SshReader reader)
    {
        //SshReader does not expose its position, so measure what is left by reading the final field from a copy
        var copy = reader;
        return 4 + copy.ReadString().Length;
    }


    private static string[] ReadStrings(ReadOnlySpan<byte> packed)
    {
        var reader = new SshReader(packed);
        var values = new List<string>();
        while (!reader.IsEmpty) {
            values.Add(reader.ReadUtf8String());
        }
        return [..values];
    }


    private static (string Name, byte[] Data)[] ReadOptions(ReadOnlySpan<byte> packed)
    {
        var reader = new SshReader(packed);
        var options = new List<(string, byte[])>();
        while (!reader.IsEmpty) {
            options.Add((reader.ReadUtf8String(), reader.ReadString().ToArray()));
        }
        return [..options];
    }
}
