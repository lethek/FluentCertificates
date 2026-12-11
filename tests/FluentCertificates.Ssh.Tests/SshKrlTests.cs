namespace FluentCertificates;

/// <summary>
/// Checks <see cref="SshKrl.Load"/> on KRLs written byte by byte from the layout in OpenSSH's
/// <c>PROTOCOL.krl</c>, and that it refuses what OpenSSH's <c>krl.c</c> refuses.
/// </summary>
public class SshKrlTests
{
    [Test]
    public async Task Load_ReadsTheHeader()
    {
        var krl = SshKrl.Load(GetKrlWithHeader(1, writer => {
            writer.WriteUInt64(3);
            writer.WriteUInt64(1_800_000_000);
            writer.WriteUInt64(0);
            writer.WriteString(ReadOnlySpan<byte>.Empty);
            writer.WriteString("comment");
        }, []));

        await Assert.That(krl.Version).IsEqualTo(3UL);
        await Assert.That(krl.GeneratedDate).IsEqualTo(DateTimeOffset.FromUnixTimeSeconds(1_800_000_000));
        await Assert.That(krl.Comment).IsEqualTo("comment");
    }


    [Test]
    public async Task Load_ABitmap_RevokesTheSerialsItsBitsName()
    {
        using var ca = SshKey.Create(SshKeyAlgorithm.Ed25519);
        //Bit N from the least significant bit revokes 10 + N: 0x0105 sets bits 0, 2 and 8
        var krl = SshKrl.Load(GetKrl(GetCertificateSection(ca.PublicKey, SshKrl.SerialBitmap, data => {
            data.WriteUInt64(10);
            data.WriteMPInt([0x01, 0x05]);
        })));

        var revoked = new List<ulong>();
        foreach (var serial in Enumerable.Range(1, 30).Select(i => (ulong)i)) {
            using var certificate = SshKrlBuilderTests.IssueCertificate(ca, serial);
            if (krl.IsRevoked(certificate)) {
                revoked.Add(serial);
            }
        }

        await Assert.That(revoked).IsEquivalentTo([10UL, 12UL, 18UL]);
    }


    [Test]
    public async Task Load_SkipsASignatureSectionUnverified()
    {
        using var ca = SshKey.Create(SshKeyAlgorithm.Ed25519);
        using var certificate = SshKrlBuilderTests.IssueCertificate(ca, 7);
        var serial = GetCertificateSection(ca.PublicKey, SshKrl.SerialList, data => data.WriteUInt64(7));

        var krl = SshKrl.Load(GetKrl(serial, writer => {
            writer.WriteByte(SshKrl.SectionSignature);
            writer.WriteString(ca.PublicKey.Blob.Span);
            writer.WriteString(new byte[64]);
        }));

        await Assert.That(krl.IsRevoked(certificate)).IsTrue();
    }


    [Test]
    public async Task Load_IgnoresANonCriticalExtension()
    {
        var krl = SshKrl.Load(GetKrl(GetExtension(critical: false)));

        await Assert.That(krl.Version).IsEqualTo(0UL);
    }


    [Test]
    public async Task Load_RefusesACriticalExtension()
    {
        await Assert.That(() => SshKrl.Load(GetKrl(GetExtension(critical: true)))).Throws<NotSupportedException>();
    }


    public static IEnumerable<Func<(string Name, Func<SshPublicKey, byte[]> Krl)>> MalformedKrls()
    {
        yield return () => ("bad magic", _ => [.. "SSHKRL\n\x01"u8, 0, 0, 0, 1]);
        yield return () => ("format version 2", _ => GetKrlWithHeader(2, null, []));
        yield return () => ("unknown section", _ => GetKrl(writer => {
            writer.WriteByte(6);
            writer.WriteString(ReadOnlySpan<byte>.Empty);
        }));
        yield return () => ("serial 0 in a list", ca => GetKrl(GetCertificateSection(ca, SshKrl.SerialList, data => data.WriteUInt64(0))));
        yield return () => ("serial 0 in a range", ca => GetKrl(GetCertificateSection(ca, SshKrl.SerialRange, data => {
            data.WriteUInt64(0);
            data.WriteUInt64(5);
        })));
        yield return () => ("serial 0 in a bitmap", ca => GetKrl(GetCertificateSection(ca, SshKrl.SerialBitmap, data => {
            data.WriteUInt64(0);
            data.WriteMPInt([0x01]);
        })));
        yield return () => ("range ending before it starts", ca => GetKrl(GetCertificateSection(ca, SshKrl.SerialRange, data => {
            data.WriteUInt64(5);
            data.WriteUInt64(4);
        })));
        yield return () => ("bitmap past the largest serial", ca => GetKrl(GetCertificateSection(ca, SshKrl.SerialBitmap, data => {
            data.WriteUInt64(UInt64.MaxValue);
            data.WriteMPInt([0x02]);
        })));
        yield return () => ("bitmap of 2049 bytes", ca => GetKrl(GetCertificateSection(ca, SshKrl.SerialBitmap, data => {
            data.WriteUInt64(1);
            data.WriteString([0x01, ..new byte[2048]]);
        })));
        yield return () => ("bitmap of 2050 bytes with a leading zero", ca => GetKrl(GetCertificateSection(ca, SshKrl.SerialBitmap, data => {
            data.WriteUInt64(1);
            data.WriteString([0x00, 0x01, ..new byte[2048]]);
        })));
        yield return () => ("SHA-256 hash of 20 bytes", _ => GetKrl(writer => {
            var data = new SshWriter();
            data.WriteString(new byte[20]);
            writer.WriteByte(SshKrl.SectionSha256);
            writer.WriteString(data.GetBytes());
        }));
        yield return () => ("unknown certificate subsection", ca => GetKrl(GetCertificateSection(ca, 0x24, _ => { })));
        yield return () => ("key ID with a NUL", ca => GetKrl(GetCertificateSection(ca, SshKrl.KeyIds, data => data.WriteString("a\0b"))));
        yield return () => ("trailing bytes in a range", ca => GetKrl(GetCertificateSection(ca, SshKrl.SerialRange, data => {
            data.WriteUInt64(1);
            data.WriteUInt64(2);
            data.WriteByte(0);
        })));
        yield return () => ("truncated", ca => GetKrl(GetCertificateSection(ca, SshKrl.SerialList, data => data.WriteUInt64(1)))[..^3]);
    }


    [Test]
    [MethodDataSource(nameof(MalformedKrls))]
    public async Task Load_RefusesWhatOpenSshRefuses(string name, Func<SshPublicKey, byte[]> createKrl)
    {
        using var ca = SshKey.Create(SshKeyAlgorithm.Ed25519);
        var data = createKrl(ca.PublicKey);

        await Assert.That(() => SshKrl.Load(data)).Throws<FormatException>();
    }


    [Test]
    public async Task IsRevoked_KeyIdThatIsNotUtf8_MatchesItsBytes()
    {
        byte[] keyId = [(byte)'k', 0xFF];
        var krl = SshKrl.Load(GetKrl(GetCertificateSection(SshCertificateParseTests.Ca.PublicKey, SshKrl.KeyIds, data => data.WriteString(keyId))));

        using var revoked = SshCertificate.Load(SshCertificateParseTests.Craft(keyId: keyId));
        using var kept = SshCertificate.Load(SshCertificateParseTests.Craft(keyId: [(byte)'k', 0xFE]));

        await Assert.That(krl.IsRevoked(revoked)).IsTrue();
        await Assert.That(krl.IsRevoked(kept)).IsFalse();
    }


    [Test]
    public async Task Load_BitmapOf2048BytesAfterALeadingZero_RevokesItsTopSerial()
    {
        //OpenSSH accepts a 2048-byte bitmap with the zero byte its top bit set needs, and nothing larger
        using var ca = SshKey.Create(SshKeyAlgorithm.Ed25519);
        var data = GetKrl(GetCertificateSection(ca.PublicKey, SshKrl.SerialBitmap, bitmap => {
            bitmap.WriteUInt64(1);
            bitmap.WriteString([0x00, 0x80, ..new byte[2047]]);
        }));

        var krl = SshKrl.Load(data);

        using var revoked = new SshCertificateBuilder().SetCertificateAuthority(ca).SetSerial(1 + 2048 * 8 - 1).Create();
        using var kept = new SshCertificateBuilder().SetCertificateAuthority(ca).SetSerial(2048 * 8 - 1).Create();
        await Assert.That(krl.IsRevoked(revoked)).IsTrue();
        await Assert.That(krl.IsRevoked(kept)).IsFalse();
    }


    private static Action<SshWriter> GetExtension(bool critical)
        => writer => {
            var data = new SshWriter();
            data.WriteString("example@fluentcertificates");
            data.WriteBoolean(critical);
            data.WriteString(ReadOnlySpan<byte>.Empty);
            writer.WriteByte(SshKrl.SectionExtension);
            writer.WriteString(data.GetBytes());
        };


    private static Action<SshWriter> GetCertificateSection(SshPublicKey ca, byte subtype, Action<SshWriter> writeSubsection)
        => writer => {
            var subsection = new SshWriter();
            writeSubsection(subsection);

            var section = new SshWriter();
            section.WriteString(ca.Blob.Span);
            section.WriteString(ReadOnlySpan<byte>.Empty);
            section.WriteByte(subtype);
            section.WriteString(subsection.GetBytes());

            writer.WriteByte(SshKrl.SectionCertificates);
            writer.WriteString(section.GetBytes());
        };


    private static byte[] GetKrl(params Action<SshWriter>[] sections)
        => GetKrlWithHeader(1, null, sections);


    private static byte[] GetKrlWithHeader(uint formatVersion, Action<SshWriter>? header, Action<SshWriter>[] sections)
    {
        var writer = new SshWriter();
        writer.WriteRaw("SSHKRL\n\0"u8);
        writer.WriteUInt32(formatVersion);
        if (header != null) {
            header(writer);
        } else {
            writer.WriteUInt64(0);
            writer.WriteUInt64(0);
            writer.WriteUInt64(0);
            writer.WriteString(ReadOnlySpan<byte>.Empty);
            writer.WriteString(ReadOnlySpan<byte>.Empty);
        }

        foreach (var section in sections) {
            section(writer);
        }
        return writer.GetBytes();
    }
}
