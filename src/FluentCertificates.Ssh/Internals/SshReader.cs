using System.Buffers.Binary;
using System.Numerics;
using System.Text;


namespace FluentCertificates;

/// <summary>
/// Reads the SSH wire data types defined in RFC 4251 s5. Every read past the end of the input throws
/// <see cref="FormatException"/>.
/// </summary>
internal ref struct SshReader(ReadOnlySpan<byte> data)
{
    public bool IsEmpty => _data.IsEmpty;


    /// <summary>Gets the number of bytes not yet read.</summary>
    public int RemainingLength => _data.Length;


    public byte ReadByte()
        => TakeBytes(1)[0];


    /// <summary>Reads a boolean. Any non-zero value is true, as RFC 4251 s5 requires.</summary>
    public bool ReadBoolean()
        => ReadByte() != 0;


    public uint ReadUInt32()
        => BinaryPrimitives.ReadUInt32BigEndian(TakeBytes(4));


    public ulong ReadUInt64()
        => BinaryPrimitives.ReadUInt64BigEndian(TakeBytes(8));


    /// <summary>Reads <paramref name="count"/> bytes with no length prefix.</summary>
    public ReadOnlySpan<byte> ReadBytes(int count)
        => TakeBytes(count);


    public ReadOnlySpan<byte> ReadString()
    {
        var length = ReadUInt32();
        if (length > (uint)_data.Length) {
            throw new FormatException($"An SSH string claims {length} bytes but only {_data.Length} remain");
        }

        return TakeBytes((int)length);
    }


    public string ReadUtf8String()
    {
        var bytes = ReadString();
        try {
            return StrictUtf8.GetString(bytes);
        } catch (DecoderFallbackException ex) {
            throw new FormatException("An SSH string is not valid UTF-8", ex);
        }
    }


    public BigInteger ReadMPInt()
        => new(ReadString(), isUnsigned: false, isBigEndian: true);


    /// <exception cref="FormatException">Thrown when a name in the list is empty.</exception>
    public string[] ReadNameList()
    {
        var text = ReadUtf8String();
        if (text.Length == 0) {
            return [];
        }

        var names = text.Split(',');
        if (names.Any(name => name.Length == 0)) {
            throw new FormatException($"An SSH name-list contains an empty name: '{text}'");
        }

        return names;
    }


    /// <summary>
    /// Converts a time in seconds since the Unix epoch, as SSH carries one in a <c>uint64</c>. A time later than
    /// <see cref="DateTimeOffset.MaxValue"/> converts to that value.
    /// </summary>
    public static DateTimeOffset ConvertFromUnixSeconds(ulong unixSeconds)
        => unixSeconds > MaxUnixSeconds ? DateTimeOffset.MaxValue : DateTimeOffset.FromUnixTimeSeconds((long)unixSeconds);


    private ReadOnlySpan<byte> TakeBytes(int count)
    {
        if (count > _data.Length) {
            throw new FormatException($"Expected {count} more bytes of SSH data but only {_data.Length} remain");
        }

        var taken = _data[..count];
        _data = _data[count..];
        return taken;
    }


    private static readonly ulong MaxUnixSeconds = (ulong)DateTimeOffset.MaxValue.ToUnixTimeSeconds();

    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    private ReadOnlySpan<byte> _data = data;
}
