using System.Buffers;
using System.Buffers.Binary;
using System.Numerics;
using System.Text;


namespace FluentCertificates;

/// <summary>
/// Writes the SSH wire data types defined in RFC 4251 s5.
/// </summary>
/// <param name="initialCapacity">
/// The bytes to reserve. A buffer that never has to grow leaves no copy of its contents behind, so a writer
/// for secret data reserves all it will need and is cleared with <see cref="Clear"/>.
/// </param>
internal sealed class SshWriter(int initialCapacity = 256)
{
    /// <summary>Gets what has been written so far, without copying it.</summary>
    public ReadOnlySpan<byte> WrittenSpan => _buffer.WrittenSpan;


    /// <summary>Zeroes what has been written and starts again.</summary>
    public void Clear()
        => _buffer.Clear();



    public void WriteByte(byte value)
        => _buffer.Write([value]);


    public void WriteBoolean(bool value)
        => WriteByte(value ? (byte)1 : (byte)0);


    public void WriteUInt32(uint value)
    {
        BinaryPrimitives.WriteUInt32BigEndian(_buffer.GetSpan(4), value);
        _buffer.Advance(4);
    }


    public void WriteUInt64(ulong value)
    {
        BinaryPrimitives.WriteUInt64BigEndian(_buffer.GetSpan(8), value);
        _buffer.Advance(8);
    }


    /// <summary>Writes <paramref name="value"/> as it is, with no length prefix.</summary>
    public void WriteRaw(ReadOnlySpan<byte> value)
        => _buffer.Write(value);


    public void WriteString(ReadOnlySpan<byte> value)
    {
        WriteUInt32((uint)value.Length);
        _buffer.Write(value);
    }


    /// <summary>Writes <paramref name="value"/> UTF-8 encoded, as RFC 4251 s5 specifies for text.</summary>
    public void WriteString(string value)
        => WriteString(Encoding.UTF8.GetBytes(value));


    /// <summary>
    /// Writes a two's complement multiple precision integer, with no unnecessary leading byte, and zero as
    /// an empty string.
    /// </summary>
    public void WriteMPInt(BigInteger value)
        => WriteString(value.IsZero ? [] : value.ToByteArray(isUnsigned: false, isBigEndian: true));


    /// <summary>
    /// Writes a non-negative multiple precision integer from its unsigned big-endian magnitude, as keys and
    /// signatures carry it.
    /// </summary>
    public void WriteMPInt(ReadOnlySpan<byte> unsignedBigEndian)
        => WriteMPInt(new BigInteger(unsignedBigEndian, isUnsigned: true, isBigEndian: true));


    /// <exception cref="ArgumentException">Thrown when a name is empty or contains a comma.</exception>
    public void WriteNameList(IEnumerable<string> names)
    {
        var list = names.ToList();
        foreach (var name in list) {
            if (name.Length == 0 || name.Contains(',')) {
                throw new ArgumentException($"A name-list entry must be non-empty and contain no comma: '{name}'", nameof(names));
            }
        }

        WriteString(Encoding.ASCII.GetBytes(String.Join(',', list)));
    }


    public byte[] GetBytes()
        => _buffer.WrittenSpan.ToArray();


    private readonly ArrayBufferWriter<byte> _buffer = new(initialCapacity);
}
