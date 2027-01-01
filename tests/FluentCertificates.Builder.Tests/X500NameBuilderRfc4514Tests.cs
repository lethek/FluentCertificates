using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using TUnit.Assertions.Enums;


namespace FluentCertificates;

public class X500NameBuilderRfc4514Tests
{
    [Test]
    public async Task Parse_MultiValuedRdn_HoldsBothAttributesInOneRdn()
    {
        var builder = new X500NameBuilder("CN=Multi Valued+OU=Sales,O=Acme");

        await Assert.That(builder.RelativeDistinguishedNames.Count).IsEqualTo(2);
        await Assert.That(builder.RelativeDistinguishedNames[0].Select(x => x.OID.Value!))
            .IsEquivalentTo([Oids.CommonName, Oids.OrganizationalUnit], CollectionOrdering.Matching);
        await Assert.That(builder.RelativeDistinguishedNames[1].Select(x => x.OID.Value!))
            .IsEquivalentTo([Oids.Organization], CollectionOrdering.Matching);
        await Assert.That(builder.GetCommonName()).IsEqualTo("Multi Valued");
    }


    [Test]
    public async Task Parse_MultiValuedRdn_EncodesTheSameOnEveryPlatform()
    {
        var actual = new X500NameBuilder("CN=Multi Valued+OU=Sales,O=Acme").Create();

        await Assert.That(actual.RawData).IsEquivalentTo(MultiValuedName().RawData, CollectionOrdering.Matching);
    }


    [Test]
    public async Task Parse_ListsRdnsInStringOrder_AndEncodesThemInReverse()
    {
        var builder = new X500NameBuilder("CN=Example,O=Acme,C=AU");

        await Assert.That(builder.RelativeDistinguishedNames.Select(x => x.Single().OID.Value!))
            .IsEquivalentTo([Oids.CommonName, Oids.Organization, Oids.CountryOrRegionName], CollectionOrdering.Matching);

        //The encoded Name starts with the country and ends with the common name
        var encoded = builder.Create().RawData;
        var countryAt = encoded.AsSpan().IndexOf(new byte[] { 0x55, 0x04, 0x06 });
        var commonNameAt = encoded.AsSpan().IndexOf(new byte[] { 0x55, 0x04, 0x03 });
        await Assert.That(countryAt).IsGreaterThan(0);
        await Assert.That(commonNameAt).IsGreaterThan(countryAt);
    }


    [Test]
    public async Task Parse_EncodesValuesAsUtf8String_AndCountryAsPrintableString_AndDomainComponentAsIa5String()
    {
        var attributes = new X500NameBuilder("CN=Example,C=AU,DC=app").RelativeDistinguishedNames
            .SelectMany(x => x)
            .ToDictionary(x => x.OID.Value!, x => x.ValueEncoding);

        await Assert.That(attributes[Oids.CommonName]).IsEqualTo(UniversalTagNumber.UTF8String);
        await Assert.That(attributes[Oids.CountryOrRegionName]).IsEqualTo(UniversalTagNumber.PrintableString);
        await Assert.That(attributes[Oids.DomainComponent]).IsEqualTo(UniversalTagNumber.IA5String);
    }


    [Test]
    public async Task Parse_DomainComponents_EqualWhatSetDomainComponentsBuilds()
    {
        var built = new X500NameBuilder().SetDomainComponents("app", "fake");

        await Assert.That(built.Equals("DC=app,DC=fake")).IsTrue();
        await Assert.That(() => new X500NameBuilder("DC=café")).Throws<FormatException>();
    }


    [Test]
    [Arguments("cn=Example", "Example")]
    [Arguments("2.5.4.3=Example", "Example")]
    [Arguments("CN=", "")]
    [Arguments("CN=a=b", "a=b")]
    [Arguments(@"CN=a\,b\+c\;d\""e\<f\>g\\h", @"a,b+c;d""e<f>g\h")]
    [Arguments(@"CN=\ lead and trail\ ", " lead and trail ")]
    [Arguments(@"CN=\#hash", "#hash")]
    [Arguments(@"CN=in ner  spaces", "in ner  spaces")]
    [Arguments(@"CN=caf\C3\A9", "café")]
    [Arguments("CN=café", "café")]
    [Arguments(@"CN=\2c\2C", ",,")]
    [Arguments("CN=#0C03616263", "abc")]
    public async Task Parse_Value_IsUnescapedAndDecoded(string name, string expected)
    {
        await Assert.That(new X500NameBuilder(name).GetCommonName()).IsEqualTo(expected);
    }


    [Test]
    [Arguments("cn", Oids.CommonName)]
    [Arguments("L", Oids.LocalityName)]
    [Arguments("st", Oids.StateOrProvinceName)]
    [Arguments("O", Oids.Organization)]
    [Arguments("Ou", Oids.OrganizationalUnit)]
    [Arguments("C", Oids.CountryOrRegionName)]
    [Arguments("STREET", Oids.StreetAddress)]
    [Arguments("DC", Oids.DomainComponent)]
    [Arguments("UID", Oids.UserId)]
    public async Task Parse_Keyword_IsCaseInsensitive(string keyword, string oid)
    {
        var builder = new X500NameBuilder($"{keyword}=x");

        await Assert.That(builder.RelativeDistinguishedNames.Single().Single().OID.Value).IsEqualTo(oid);
    }


    [Test]
    public async Task Parse_Empty_IsAnEmptyBuilder()
    {
        await Assert.That(new X500NameBuilder("").RelativeDistinguishedNames).IsEmpty();
    }


    [Test]
    public async Task Parse_HexString_KeepsANonCharacterValueAsRawDer()
    {
        var attribute = new X500NameBuilder("1.2.3.4=#02020102").RelativeDistinguishedNames.Single().Single();

        await Assert.That(attribute.Value).IsNull();
        await Assert.That(attribute.DerValue.ToArray()).IsEquivalentTo(new byte[] { 0x02, 0x02, 0x01, 0x02 }, CollectionOrdering.Matching);
    }


    /// <summary>RFC 4514 s2.4 and s3 define a #hex value as BER, so BER input is accepted and written out as DER.</summary>
    [Test]
    [Arguments("1.2.3.4=#30800401410000", new byte[] { 0x30, 0x03, 0x04, 0x01, 0x41 })]
    [Arguments("1.2.3.4=#300724800401410000", new byte[] { 0x30, 0x03, 0x04, 0x01, 0x41 })]
    [Arguments("1.2.3.4=#0481012A", new byte[] { 0x04, 0x01, 0x2A })]
    [Arguments("1.2.3.4=#010101", new byte[] { 0x01, 0x01, 0xFF })]
    [Arguments("1.2.3.4=#3106020102020101", new byte[] { 0x31, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02 })]
    public async Task Parse_HexStringInBer_IsNormalisedToDer(string name, byte[] expected)
    {
        var attribute = new X500NameBuilder(name).RelativeDistinguishedNames.Single().Single();

        await Assert.That(attribute.DerValue.ToArray()).IsEquivalentTo(expected, CollectionOrdering.Matching);
    }


    [Test]
    [Arguments("CN=#0C810161", "a")]
    [Arguments("CN=#2C800401610401620000", "ab")]
    public async Task Parse_HexStringInBer_AStringIsDecoded(string name, string expected)
    {
        await Assert.That(new X500NameBuilder(name).GetCommonName()).IsEqualTo(expected);
    }


    [Test]
    public async Task Constructor_FromDer_ABerValue_IsReadAndWrittenBackAsDer()
    {
        //The value has a length that is longer than it needs to be
        var name = new X500DistinguishedName(Convert.FromHexString("300D310B300906035504030C810161"));

        var builder = new X500NameBuilder(name);

        await Assert.That(builder.GetCommonName()).IsEqualTo("a");
        await Assert.That(Convert.ToHexString(builder.Create().RawData)).IsEqualTo("300C310A300806035504030C0161");
    }


    [Test]
    [Arguments("S", "2.5.4.8")]
    [Arguments("SERIALNUMBER", "2.5.4.5")]
    [Arguments("E", "1.2.840.113549.1.9.1")]
    [Arguments("G", "2.5.4.42")]
    [Arguments("I", "2.5.4.43")]
    [Arguments("SN", "2.5.4.4")]
    [Arguments("T", "2.5.4.12")]
    [Arguments("userId", "0.9.2342.19200300.100.1.1")]
    [Arguments("dnQualifier", "2.5.4.46")]
    [Arguments("PostalCode", "2.5.4.17")]
    [Arguments("Phone", "2.5.4.20")]
    [Arguments("organizationIdentifier", "2.5.4.97")]
    [Arguments("businessCategory", "2.5.4.15")]
    [Arguments("jurisdictionLocalityName", "1.3.6.1.4.1.311.60.2.1.1")]
    [Arguments("OID.1.2.3.4", "1.2.3.4")]
    public async Task Parse_AKeywordDotNetWrites_NamesItsAttributeType(string keyword, string oid)
    {
        var builder = new X500NameBuilder($"{keyword}=12");

        await Assert.That(builder.RelativeDistinguishedNames[0].Single().OID.Value).IsEqualTo(oid);
    }


    [Test]
    [Arguments("CN=\"Smith, John\"", "Smith, John")]
    [Arguments("CN=\"a\"\"b\"", "a\"b")]
    [Arguments("CN=\" a \"", " a ")]
    [Arguments("CN=\"a\\b\"", "a\\b")]
    [Arguments("CN=\"\"", "")]
    [Arguments("CN=\"a+b\" + OU=c", "a+b")]
    public async Task Parse_AQuotedValue_ReadsItAsDotNetWritesIt(string name, string value)
    {
        await Assert.That(new X500NameBuilder(name).GetCommonName()).IsEqualTo(value);
    }


    [Test]
    [Arguments("2.5.4.3")]
    [Arguments("2.5.4.4")]
    [Arguments("2.5.4.5")]
    [Arguments("2.5.4.7")]
    [Arguments("2.5.4.8")]
    [Arguments("2.5.4.9")]
    [Arguments("2.5.4.10")]
    [Arguments("2.5.4.11")]
    [Arguments("2.5.4.12")]
    [Arguments("2.5.4.13")]
    [Arguments("2.5.4.15")]
    [Arguments("2.5.4.16")]
    [Arguments("2.5.4.17")]
    [Arguments("2.5.4.18")]
    [Arguments("2.5.4.19")]
    [Arguments("2.5.4.20")]
    [Arguments("2.5.4.21")]
    [Arguments("2.5.4.23")]
    [Arguments("2.5.4.24")]
    [Arguments("2.5.4.25")]
    [Arguments("2.5.4.27")]
    [Arguments("2.5.4.41")]
    [Arguments("2.5.4.42")]
    [Arguments("2.5.4.43")]
    [Arguments("2.5.4.44")]
    [Arguments("2.5.4.45")]
    [Arguments("2.5.4.46")]
    [Arguments("2.5.4.51")]
    [Arguments("2.5.4.65")]
    [Arguments("2.5.4.72")]
    [Arguments("2.5.4.97")]
    [Arguments("0.9.2342.19200300.100.1.1")]
    [Arguments("0.9.2342.19200300.100.1.3")]
    [Arguments("0.9.2342.19200300.100.1.25")]
    [Arguments("1.2.840.113549.1.9.1")]
    [Arguments("1.2.840.113549.1.9.2")]
    [Arguments("1.2.840.113549.1.9.8")]
    [Arguments("1.3.6.1.4.1.311.60.2.1.1")]
    [Arguments("1.3.6.1.4.1.311.60.2.1.2")]
    [Arguments("1.3.6.1.4.1.311.60.2.1.3")]
    [Arguments("1.2.3.4")]
    public async Task Parse_TheSubjectDotNetPrints_ReadsAnEquivalentName(string oid)
    {
        using var cert = new CertificateBuilder()
            .SetSubject(new X500NameBuilder().Add(oid, "12").AddRelativeDistinguishedName(
                new X500Attribute(Oids.CommonNameOid, UniversalTagNumber.UTF8String, "Smith, \"J\""),
                new X500Attribute(Oids.OrganizationalUnitOid, UniversalTagNumber.UTF8String, "b")))
            .Create();

        var builder = new X500NameBuilder(cert.Subject);

        await Assert.That(builder.EquivalentTo(cert.SubjectName)).IsTrue();
        await Assert.That(builder.ToString()).IsEqualTo(cert.Subject);
    }


    //.NET leaves a backslash as it is, so these are also what it prints for a value ending in one
    [Test]
    [Arguments(@"CN=a\, O=b")]
    [Arguments(@"CN=a\ + OU=b")]
    public async Task Parse_AnEscapeThatDotNetAlsoPrintsWithAnotherMeaning_ThrowsFormatException(string name)
    {
        await Assert.That(() => new X500NameBuilder(name)).Throws<FormatException>();
    }


    [Test]
    [Arguments("a, b", @"CN=a\,\20b")]
    [Arguments("a,  b", @"CN=a\,\20 b")]
    public async Task ToRfc4514String_ASpaceAfterAComma_IsWrittenSoItReadsBack(string value, string expected)
    {
        var builder = new X500NameBuilder().SetCommonName(value);

        await Assert.That(builder.ToRfc4514String()).IsEqualTo(expected);
        await Assert.That(new X500NameBuilder(expected).GetCommonName()).IsEqualTo(value);
    }


    [Test]
    public async Task ToString_WritesWhatDotNetPrints()
    {
        var builder = new X500NameBuilder().SetCommonName("Example").SetState("Queensland");

        await Assert.That(builder.ToString()).IsEqualTo(builder.Create().Name);
    }


    [Test]
    public async Task ToRfc4514String_OfAnOidTypedValue_ReadsBackWithTheSameEncoding()
    {
        var builder = new X500NameBuilder().SetSerialNumber("123").SetGivenName("Given");

        await Assert.That(new X500NameBuilder(builder.ToRfc4514String())).IsEqualTo(builder);
    }


    [Test]
    [Arguments("CN=a, O=b", "CN=a,O=b")]
    [Arguments("CN=a,   O=b", "CN=a,O=b")]
    [Arguments("CN=a+ OU=b, O=c", "CN=a+OU=b,O=c")]
    [Arguments(@"CN=a, O=\ b", @"CN=a,O=\ b")]
    [Arguments("CN=a + OU=b, O=c", "CN=a+OU=b,O=c")]
    [Arguments("CN=a  +OU=b", "CN=a+OU=b")]
    [Arguments(@"CN=a\  + OU=b", @"CN=a\ +OU=b")]
    [Arguments("CN=#0C0161 + OU=b", "CN=a+OU=b")]
    public async Task Parse_SpacesAfterASeparator_AreIgnored(string name, string unspaced)
    {
        await Assert.That(new X500NameBuilder(name)).IsEqualTo(new X500NameBuilder(unspaced));
    }


    [Test]
    [Arguments("CN=a , O=b")]
    [Arguments("CN=a, ")]
    [Arguments("CN=a,\tO=b")]
    [Arguments("CN=a,O=b,")]
    [Arguments(",CN=a")]
    [Arguments("CN=a,,O=b")]
    [Arguments("CN=a+")]
    [Arguments("CN=a++OU=b")]
    [Arguments("+CN=a")]
    [Arguments("CN=a;O=b")]
    [Arguments("CN=\"a")]
    [Arguments("CN=\"a\"b")]
    [Arguments("CN=\"a\" ,O=b")]
    [Arguments("OID.=a")]
    [Arguments("OID.CN=a")]
    [Arguments(" CN=a")]
    [Arguments("CN =a")]
    [Arguments("CN= a")]
    [Arguments("CN=a ")]
    [Arguments("CN=#")]
    [Arguments("CN=#0")]
    [Arguments("CN=#ZZ")]
    [Arguments("CN=#0C0161FF")]
    [Arguments("1.2.3.4=#230403020041")]
    [Arguments("1.2.3.4=#0100")]
    [Arguments("1.2.3.4=#24800201010000")]
    [Arguments("CN=#0C")]
    [Arguments("CN=a<b")]
    [Arguments("CN=a>b")]
    [Arguments(@"CN=a\")]
    [Arguments(@"CN=a\G0")]
    [Arguments(@"CN=\FF")]
    [Arguments("CN")]
    [Arguments("=a")]
    [Arguments("FOO=a")]
    [Arguments("1.40=a")]
    [Arguments("0.40=a")]
    [Arguments("1.100=a")]
    [Arguments("3.1=a")]
    [Arguments("01.2=a")]
    [Arguments("2.5.4.3.=a")]
    public async Task Parse_NonConformingString_ThrowsFormatException(string name)
    {
        await Assert.That(() => new X500NameBuilder(name)).Throws<FormatException>();
    }


    [Test]
    [Arguments("C=Ä")]
    [Arguments("C=a*b")]
    [Arguments("C=a@b")]
    [Arguments("C=a_b")]
    public async Task Parse_ACountryPrintableStringCannotHold_ThrowsFormatException(string name)
    {
        await Assert.That(() => new X500NameBuilder(name)).Throws<FormatException>();
        await Assert.That(new X500NameBuilder().SetCommonName("x").Equals(name)).IsFalse();
    }


    [Test]
    [Arguments(UniversalTagNumber.PrintableString, "a*b")]
    [Arguments(UniversalTagNumber.PrintableString, "a@b")]
    [Arguments(UniversalTagNumber.PrintableString, "Ä")]
    [Arguments(UniversalTagNumber.NumericString, "12a")]
    [Arguments(UniversalTagNumber.IA5String, "Ä")]
    [Arguments(UniversalTagNumber.VisibleString, "a\tb")]
    [Arguments(UniversalTagNumber.UTF8String, "\uD800")]
    [Arguments(UniversalTagNumber.BMPString, "\U0001F600")]
    [Arguments(UniversalTagNumber.Integer, "1")]
    [Arguments(UniversalTagNumber.T61String, "café")]
    public async Task Attribute_AValueItsEncodingCannotHold_ThrowsArgumentException(UniversalTagNumber encoding, string value)
    {
        await Assert.That(() => new X500Attribute(Oids.CommonNameOid, encoding, value)).Throws<ArgumentException>();
    }


    [Test]
    [Arguments(UniversalTagNumber.PrintableString, "Ab 0'()+,-./:=?")]
    [Arguments(UniversalTagNumber.NumericString, "12 3")]
    [Arguments(UniversalTagNumber.IA5String, "a@b_c\t")]
    [Arguments(UniversalTagNumber.VisibleString, "a@b~")]
    [Arguments(UniversalTagNumber.UTF8String, "café \U0001F600")]
    [Arguments(UniversalTagNumber.BMPString, "café")]
    [Arguments(UniversalTagNumber.T61String, "abc")]
    public async Task Attribute_AValueItsEncodingCanHold_IsAccepted(UniversalTagNumber encoding, string value)
    {
        await Assert.That(new X500Attribute(Oids.CommonNameOid, encoding, value).Value).IsEqualTo(value);
    }


    [Test]
    public async Task Attribute_AnOidWithNoValue_Throws()
    {
        await Assert.That(() => new X500Attribute(new Oid(), UniversalTagNumber.UTF8String, "x")).Throws<ArgumentException>();
        await Assert.That(() => X500Attribute.CreateFromDer(new Oid(), new byte[] { 0x05, 0x00 })).Throws<ArgumentException>();
    }


    [Test]
    public async Task Parse_Null_ThrowsArgumentNullException()
    {
        await Assert.That(() => new X500NameBuilder((string)null!)).Throws<ArgumentNullException>();
    }


    [Test]
    public async Task ToRfc4514String_ListsRdnsMostSpecificFirstWithoutSpaces()
    {
        var builder = new X500NameBuilder().SetCommonName("Example").SetOrganization("Acme").SetCountry("AU");

        await Assert.That(builder.ToRfc4514String()).IsEqualTo("CN=Example,O=Acme,C=AU");
    }


    [Test]
    public async Task ToRfc4514String_JoinsAMultiValuedRdnWithPlus()
    {
        //DER sorts a SET OF by encoding, and OU's shorter encoding comes before CN's longer one
        await Assert.That(new X500NameBuilder(MultiValuedName()).ToRfc4514String()).IsEqualTo("OU=Sales+CN=Multi Valued,O=Acme");
    }


    [Test]
    [Arguments("a,b+c;d\"e<f>g\\h", @"a\,b\+c\;d\""e\<f\>g\\h")]
    [Arguments(" lead and trail ", @"\ lead and trail\ ")]
    [Arguments("#hash", @"\#hash")]
    [Arguments("a#b c", "a#b c")]
    [Arguments("a=b", "a=b")]
    [Arguments("café", "café")]
    [Arguments("nul\0here", @"nul\00here")]
    [Arguments("", "")]
    public async Task ToRfc4514String_EscapesOnlyWhatRfc4514Requires(string value, string expected)
    {
        await Assert.That(new X500NameBuilder().SetCommonName(value).ToRfc4514String()).IsEqualTo($"CN={expected}");
    }


    [Test]
    public async Task ToRfc4514String_NamesAnAttributeWithoutAKeywordByItsOid()
    {
        var builder = new X500NameBuilder().SetSerialNumber("123").SetGivenName("Given");

        await Assert.That(builder.ToRfc4514String()).IsEqualTo($"{Oids.SerialNumber}=#1303313233,{Oids.GivenName}=#0C05476976656E");
    }


    [Test]
    public async Task ToRfc4514String_WritesARawValueAsHex()
    {
        await Assert.That(new X500NameBuilder("1.2.3.4=#02020102").ToRfc4514String()).IsEqualTo("1.2.3.4=#02020102");
    }


    [Test]
    [Arguments("CN=Example,O=Acme,C=AU")]
    [Arguments("CN=Multi Valued+OU=Sales,O=Acme")]
    [Arguments(@"CN=a\,b\+c\;d\""e\<f\>g\\h\ ,O=\#x")]
    [Arguments("1.2.3.4=#02020102,CN=x")]
    [Arguments("DC=app,DC=fake")]
    [Arguments("")]
    public async Task ToRfc4514String_OfAParsedString_ReturnsTheString(string name)
    {
        await Assert.That(new X500NameBuilder(name).ToRfc4514String()).IsEqualTo(name);
    }


    [Test]
    public async Task Create_MultiValuedRdn_SortsItsSetOfAsDerRequires()
    {
        //DER orders a SET OF by encoding, and OU's shorter one sorts before CN's whichever way they are added
        var builder = new X500NameBuilder()
            .AddRelativeDistinguishedName(
                new X500Attribute(Oids.CommonNameOid, UniversalTagNumber.UTF8String, "Multi Valued"),
                new X500Attribute(Oids.OrganizationalUnitOid, UniversalTagNumber.UTF8String, "Sales")
            )
            .SetOrganization("Acme");

        await Assert.That(builder.Create().RawData).IsEquivalentTo(MultiValuedName().RawData, CollectionOrdering.Matching);
    }


    [Test]
    public async Task Constructor_FromDer_KeepsAMultiValuedRdnAndRoundTripsItsBytes()
    {
        var name = MultiValuedName();

        var builder = new X500NameBuilder(name);

        await Assert.That(builder.RelativeDistinguishedNames.Count).IsEqualTo(2);
        await Assert.That(builder.RelativeDistinguishedNames[0].Count).IsEqualTo(2);
        await Assert.That(builder.Create().RawData).IsEquivalentTo(name.RawData, CollectionOrdering.Matching);
    }


    [Test]
    public async Task Constructor_FromDer_KeepsANonCharacterValueAsRawDer()
    {
        var name = NameWithIntegerAttribute();

        var builder = new X500NameBuilder(name);
        var attribute = builder.RelativeDistinguishedNames.Single().Single();

        await Assert.That(attribute.Value).IsNull();
        await Assert.That(attribute.DerValue.ToArray()).IsEquivalentTo(new byte[] { 0x02, 0x01, 0x07 }, CollectionOrdering.Matching);
        await Assert.That(builder.Create().RawData).IsEquivalentTo(name.RawData, CollectionOrdering.Matching);
    }


    [Test]
    public async Task Constructor_FromDer_KeepsAT61StringAsRawDer()
    {
        //T61String is not a character set .NET decodes faithfully: E9 reads as Latin-1 and would be written back as UTF-8
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence()) {
            using (writer.PushSetOf()) {
                using (writer.PushSequence()) {
                    writer.WriteObjectIdentifier(Oids.CommonName);
                    writer.WriteEncodedValue(new byte[] { 0x14, 0x01, 0xE9 });
                }
            }
        }
        var name = new X500DistinguishedName(writer.Encode());

        var builder = new X500NameBuilder(name);

        await Assert.That(builder.RelativeDistinguishedNames.Single().Single().Value).IsNull();
        await Assert.That(builder.Create().RawData).IsEquivalentTo(name.RawData, CollectionOrdering.Matching);
    }


    [Test]
    public async Task Constructor_FromDer_AnAsciiT61String_IsReadAsTextAndRoundTrips()
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence()) {
            using (writer.PushSetOf()) {
                using (writer.PushSequence()) {
                    writer.WriteObjectIdentifier(Oids.CommonName);
                    writer.WriteEncodedValue(new byte[] { 0x14, 0x03, 0x61, 0x62, 0x63 });
                }
            }
        }
        var name = new X500DistinguishedName(writer.Encode());

        var builder = new X500NameBuilder(name);

        await Assert.That(builder.GetCommonName()).IsEqualTo("abc");
        await Assert.That(builder.Create().RawData).IsEquivalentTo(name.RawData, CollectionOrdering.Matching);
    }


    [Test]
    public async Task AttributeSet_ANullAttribute_Throws()
    {
        await Assert.That(() => new X500AttributeSet(null!)).Throws<ArgumentNullException>();
        await Assert.That(() => new X500AttributeSet([null!])).Throws<ArgumentNullException>();
    }


    [Test]
    public async Task AttributeSet_ReadsAsAListInTheOrderGiven()
    {
        var cn = new X500Attribute(Oids.CommonNameOid, UniversalTagNumber.UTF8String, "x");
        var ou = new X500Attribute(Oids.OrganizationalUnitOid, UniversalTagNumber.UTF8String, "y");

        var set = new X500AttributeSet([ou, cn]);

        await Assert.That(set.Count).IsEqualTo(2);
        await Assert.That(set[0]).IsEqualTo(ou);
        await Assert.That(set.SequenceEqual([ou, cn])).IsTrue();
        await Assert.That(set.Equals(new X500AttributeSet([cn, ou]))).IsTrue();
    }


    [Test]
    public async Task Constructor_FromDer_AnEmptyRdn_ThrowsCryptographicException()
    {
        //A relative distinguished name is a SET SIZE (1..MAX), so an empty one is not a Name
        var name = new X500DistinguishedName(new byte[] { 0x30, 0x02, 0x31, 0x00 });

        await Assert.That(() => new X500NameBuilder(name)).Throws<CryptographicException>();
    }


    [Test]
    public async Task Constructor_FromDer_AnEmptyName_IsAnEmptyBuilder()
    {
        await Assert.That(new X500NameBuilder(new X500DistinguishedName(new byte[] { 0x30, 0x00 })).RelativeDistinguishedNames).IsEmpty();
    }


    [Test]
    public async Task RelativeDistinguishedNames_AnRdnWithoutAttributes_ThrowsArgumentException()
    {
        await Assert.That(() => new X500NameBuilder { RelativeDistinguishedNames = [new X500AttributeSet([])] }).Throws<ArgumentException>();
    }


    [Test]
    public async Task RelativeDistinguishedNames_ANullRdn_ThrowsArgumentNullException()
    {
        await Assert.That(() => new X500NameBuilder { RelativeDistinguishedNames = [null!] }).Throws<ArgumentNullException>();
    }


    [Test]
    public async Task RelativeDistinguishedNames_ANullList_ThrowsArgumentNullException()
    {
        await Assert.That(() => new X500NameBuilder { RelativeDistinguishedNames = null! }).Throws<ArgumentNullException>();
    }


    [Test]
    public async Task Remove_TakesTheAttributeOutOfAMultiValuedRdn_AndKeepsTheOthers()
    {
        var builder = new X500NameBuilder("CN=Multi Valued+OU=Sales,O=Acme").Remove(Oids.CommonNameOid);

        await Assert.That(builder.ToRfc4514String()).IsEqualTo("OU=Sales,O=Acme");
    }


    [Test]
    public async Task Remove_AnRdnsOnlyAttribute_DropsTheRdn()
    {
        var builder = new X500NameBuilder("CN=Multi Valued+OU=Sales,O=Acme").Remove(Oids.OrganizationOid);

        await Assert.That(builder.RelativeDistinguishedNames.Count).IsEqualTo(1);
    }


    [Test]
    public async Task Equals_AMultiValuedRdnWritten_InEitherOrder_IsTheSameName()
    {
        var a = new X500NameBuilder("CN=x+OU=y");
        var b = new X500NameBuilder("OU=y+CN=x");

        await Assert.That(a.Equals(b)).IsTrue();
        await Assert.That(a.GetHashCode()).IsEqualTo(b.GetHashCode());
    }


    [Test]
    public async Task Equals_String_UsesTheRfc4514Parser()
    {
        var builder = new X500NameBuilder().SetCommonName("Multi Valued").SetOrganization("Acme");

        await Assert.That(builder.Equals("CN=Multi Valued,O=Acme")).IsTrue();
        await Assert.That(builder.Equals("O=Acme,CN=Multi Valued")).IsFalse();
        await Assert.That(builder.EquivalentTo("O=Acme,CN=Multi Valued")).IsFalse();
        await Assert.That(builder.EquivalentTo("O=Acme,CN=Multi Valued", X500NameComparer.ValuesAnyOrder)).IsTrue();
        await Assert.That(builder.Equals("CN=Multi Valued, O=Acme")).IsTrue();
        await Assert.That(builder.Equals("CN=a;O=b")).IsFalse();
        await Assert.That(builder.EquivalentTo("CN=a;O=b")).IsFalse();
        await Assert.That(builder.EquivalentTo((string?)null)).IsFalse();
    }


    [Test]
    public async Task EquivalentTo_AMultiValuedString_MatchesTheSameDer()
    {
        await Assert.That(new X500NameBuilder(MultiValuedName()).EquivalentTo("CN=Multi Valued+OU=Sales,O=Acme")).IsTrue();
    }


    /// <summary>"CN=Multi Valued+OU=Sales,O=Acme" as DER, spelt out by hand so it does not depend on the parser.</summary>
    private static X500DistinguishedName MultiValuedName()
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence()) {
            using (writer.PushSetOf()) {
                WriteAttribute(writer, Oids.Organization, "Acme");
            }
            using (writer.PushSetOf()) {
                WriteAttribute(writer, Oids.CommonName, "Multi Valued");
                WriteAttribute(writer, Oids.OrganizationalUnit, "Sales");
            }
        }
        return new X500DistinguishedName(writer.Encode());
    }


    private static X500DistinguishedName NameWithIntegerAttribute()
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence()) {
            using (writer.PushSetOf()) {
                using (writer.PushSequence()) {
                    writer.WriteObjectIdentifier("1.2.3.4");
                    writer.WriteInteger(7);
                }
            }
        }
        return new X500DistinguishedName(writer.Encode());
    }


    private static void WriteAttribute(AsnWriter writer, string oid, string value)
    {
        using (writer.PushSequence()) {
            writer.WriteObjectIdentifier(oid);
            writer.WriteCharacterString(UniversalTagNumber.UTF8String, value);
        }
    }
}
