using System.Numerics;

namespace FluentCertificates;

/// <summary>
/// The expected bytes are RFC 4251 s5's own worked examples, not values derived from the encoder.
/// </summary>
public class SshWireTests
{
    [Test]
    [Arguments("0", "00000000")]
    [Arguments("09a378f9b2e332a7", "0000000809a378f9b2e332a7")]
    [Arguments("80", "000000020080")]
    [Arguments("-1234", "00000002edcc")]
    [Arguments("-deadbeef", "00000005ff21524111")]
    public async Task MPInt_MatchesTheRfc4251Examples(string hex, string expected)
    {
        var value = ParseHex(hex);

        var writer = new SshWriter();
        writer.WriteMPInt(value);
        var encoded = writer.GetBytes();

        await Assert.That(Convert.ToHexString(encoded).ToLowerInvariant()).IsEqualTo(expected);
        await Assert.That(ReadMPInt(encoded)).IsEqualTo(value);
    }


    [Test]
    public async Task String_IsALengthPrefixedByteSequence()
    {
        var writer = new SshWriter();
        writer.WriteString("testing");

        await Assert.That(Convert.ToHexString(writer.GetBytes())).IsEqualTo("0000000774657374696E67");
    }


    [Test]
    [Arguments(new string[0], "00000000")]
    [Arguments(new[] { "zlib" }, "000000047a6c6962")]
    [Arguments(new[] { "zlib", "none" }, "000000097a6c69622c6e6f6e65")]
    public async Task NameList_MatchesTheRfc4251Examples(string[] names, string expected)
    {
        var writer = new SshWriter();
        writer.WriteNameList(names);
        var encoded = writer.GetBytes();

        await Assert.That(Convert.ToHexString(encoded).ToLowerInvariant()).IsEqualTo(expected);
        await Assert.That(ReadNameList(encoded)).IsEquivalentTo(names);
    }


    [Test]
    [Arguments("")]
    [Arguments("a,b")]
    public async Task NameList_RefusesANameThatCannotBeEncoded(string name)
    {
        var writer = new SshWriter();

        await Assert.That(() => writer.WriteNameList(["zlib", name])).Throws<ArgumentException>();
    }


    [Test]
    public async Task NameList_RefusesAnEmptyNameOnRead()
    {
        var writer = new SshWriter();
        writer.WriteString("zlib,,none");

        await Assert.That(() => ReadNameList(writer.GetBytes())).Throws<FormatException>();
    }


    [Test]
    public async Task FixedWidthTypes_AreBigEndian()
    {
        var writer = new SshWriter();
        writer.WriteByte(0x7f);
        writer.WriteBoolean(true);
        writer.WriteBoolean(false);
        writer.WriteUInt32(0x29b7f4aa);
        writer.WriteUInt64(0x0102030405060708);
        var encoded = writer.GetBytes();

        await Assert.That(Convert.ToHexString(encoded)).IsEqualTo("7F010029B7F4AA0102030405060708");

        var reader = new SshReader(encoded);
        var values = (reader.ReadByte(), reader.ReadBoolean(), reader.ReadBoolean(), reader.ReadUInt32(), reader.ReadUInt64(), reader.IsEmpty);
        await Assert.That(values).IsEqualTo(((byte)0x7f, true, false, 0x29b7f4aau, 0x0102030405060708ul, true));
    }


    /// <summary>RFC 4251 s5: "All non-zero values MUST be interpreted as TRUE".</summary>
    [Test]
    public async Task Boolean_ReadsAnyNonZeroValueAsTrue()
    {
        var reader = new SshReader([0x02]);

        await Assert.That(reader.ReadBoolean()).IsTrue();
    }


    [Test]
    public async Task String_RefusesALengthPastTheEndOfTheInput()
    {
        await Assert.That(() => new SshReader([0, 0, 0, 5, 1, 2]).ReadString().ToArray()).Throws<FormatException>();
    }


    [Test]
    public async Task UInt32_RefusesTruncatedInput()
    {
        await Assert.That(() => new SshReader([0, 0, 1]).ReadUInt32()).Throws<FormatException>();
    }


    private static BigInteger ParseHex(string hex)
        => hex.StartsWith('-')
            ? -BigInteger.Parse("0" + hex[1..], System.Globalization.NumberStyles.HexNumber)
            : BigInteger.Parse("0" + hex, System.Globalization.NumberStyles.HexNumber);


    private static BigInteger ReadMPInt(byte[] encoded)
    {
        var reader = new SshReader(encoded);
        return reader.ReadMPInt();
    }


    private static string[] ReadNameList(byte[] encoded)
    {
        var reader = new SshReader(encoded);
        return reader.ReadNameList();
    }
}
