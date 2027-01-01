using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using Org.BouncyCastle.Asn1.X509;

using TUnit.Assertions.Enums;


namespace FluentCertificates;

public class X500NameBuilderTests
{
    [Test]
    public async Task Create_Empty_Builder()
    {
        var builder = new X500NameBuilder();
        await Assert.That(builder.RelativeDistinguishedNames).IsEmpty();
        await Assert.That(builder.ToRfc4514String()).IsEmpty();
    }


    [Test]
    public async Task Create_Builder_FromString()
    {
        const string expected = "DC=app,DC=fake";
        await Assert.That(new X500NameBuilder(expected).ToRfc4514String()).IsEqualTo(expected);
    }


    [Test]
    public async Task Create_Builder_FromX509Name()
    {
        const string expected = "DC=app,DC=fake";
        await Assert.That(new X500NameBuilder(new X509Name(expected).ConvertToDotNet()).ToRfc4514String()).IsEqualTo(expected);
    }


    [Test]
    public async Task Create_Builder_FromX500DistinguishedName()
    {
        const string expected = "DC=app,DC=fake";
        await Assert.That(new X500NameBuilder(new X500DistinguishedName(expected)).ToRfc4514String()).IsEqualTo(expected);
    }


    [Test]
    public async Task Add_Multiple_Matching_Attributes()
    {
        var dcOid = Oid.FromFriendlyName("DC", OidGroup.Attribute);
        var expected = new[] {
            (dcOid, UniversalTagNumber.IA5String, "app"),
            (dcOid, UniversalTagNumber.IA5String, "fake")
        };

        //All of the assertions below demonstrate equivalent, alternative syntaxes

        await Assert
            .That(GetAttributes(new X500NameBuilder().AddDomainComponent("app").AddDomainComponent("fake")))
            .IsEquivalentTo(expected, X500RdnTupleComparer, CollectionOrdering.Matching);

        await Assert
            .That(GetAttributes(new X500NameBuilder().AddDomainComponents("app", "fake")))
            .IsEquivalentTo(expected, X500RdnTupleComparer, CollectionOrdering.Matching);

        await Assert
            .That(GetAttributes(new X500NameBuilder()
                .Add(dcOid, UniversalTagNumber.IA5String, "app")
                .Add(dcOid, UniversalTagNumber.IA5String, "fake")))
            .IsEquivalentTo(expected, X500RdnTupleComparer, CollectionOrdering.Matching);

        //Specify OID by an Oid instance
        await Assert
            .That(GetAttributes(new X500NameBuilder()
                .Add(dcOid, UniversalTagNumber.IA5String, "app", "fake")))
            .IsEquivalentTo(expected, X500RdnTupleComparer, CollectionOrdering.Matching);

        //Specify OID by its friendly-name string
        await Assert
            .That(GetAttributes(new X500NameBuilder()
                .Add("DC", UniversalTagNumber.IA5String, "app", "fake")))
            .IsEquivalentTo(expected, X500RdnTupleComparer, CollectionOrdering.Matching);

        //Specify OID by its value string
        await Assert
            .That(GetAttributes(new X500NameBuilder()
                .Add("0.9.2342.19200300.100.1.25", UniversalTagNumber.IA5String, "app", "fake")))
            .IsEquivalentTo(expected, X500RdnTupleComparer, CollectionOrdering.Matching);
    }


    [Test]
    public async Task Clear_Removes_All_Attributes()
    {
        var builder = new X500NameBuilder()
            .SetOrganizationalUnits("services")
            .SetDomainComponents("app", "fake")
            .Clear();

        await Assert.That(builder.RelativeDistinguishedNames).IsEmpty();
        await Assert.That(builder.Create().Name).IsEmpty();
    }


    [Test]
    public async Task Converts_Implicitly_To_String()
    {
        const string expected = "DC=app,DC=fake";

        var actual = (string)new X500NameBuilder().SetDomainComponents("app", "fake");

        await Assert.That(actual).IsEqualTo("DC=app, DC=fake");
    }


    [Test]
    public async Task Converts_Implicitly_To_X500DistinguishedName()
    {
        var expected = new X500DistinguishedName("DC=app, DC=fake");

        X500DistinguishedName actual = new X500NameBuilder().SetDomainComponents("app", "fake");

        await Assert
            .That(actual.Decode(X500DistinguishedNameFlags.Reversed))
            .IsEqualTo(expected.Decode(X500DistinguishedNameFlags.Reversed));
    }


    [Test]
    public async Task Set_Removes_Matching_Attributes_Then_Adds()
    {
        await Assert
            .That(new X500NameBuilder()
                .SetDomainComponents("app", "fake")
                .Create()
                .Name)
            .IsEqualTo("DC=app, DC=fake");

        await Assert
            .That(new X500NameBuilder()
                .AddOrganizationalUnit("services")
                .AddDomainComponents("old", "domain", "to", "remove")
                .SetDomainComponents("app", "fake")
                .Create()
                .Name)
            .IsEqualTo("OU=services, DC=app, DC=fake");
    }


    [Test]
    [Arguments($"CN={nameof(Equality_With_X500DistinguishedName)}, O=SMMX, C=AU")]
    [Arguments($"CN={nameof(Equality_With_X500DistinguishedName)},O=SMMX,C=AU")]
    public async Task Equality_With_X500DistinguishedName(string dn)
    {
        var rightOrder = new X500NameBuilder()
            .SetCommonName(nameof(Equality_With_X500DistinguishedName))
            .SetOrganization("SMMX")
            .SetCountry("AU");

        var wrongOrder = new X500NameBuilder()
            .SetOrganization("SMMX")
            .SetCommonName(nameof(Equality_With_X500DistinguishedName))
            .SetCountry("AU");

        var name = new X500DistinguishedName(dn);
        await Assert.That(rightOrder.EquivalentTo(name, X500NameComparer.Values)).IsTrue();
        await Assert.That(wrongOrder.EquivalentTo(name, X500NameComparer.ValuesAnyOrder)).IsTrue();
    }


    [Test]
    [Arguments($"CN={nameof(Inequality_With_X500DistinguishedName)}, O=SMMX, C=AU")]
    [Arguments($"CN={nameof(Inequality_With_X500DistinguishedName)},O=SMMX,C=AU")]
    public async Task Inequality_With_X500DistinguishedName(string dn)
    {
        var wrongOrder = new X500NameBuilder()
            .SetOrganization("SMMX")
            .SetCommonName(nameof(Inequality_With_X500DistinguishedName))
            .SetCountry("AU");

        var name = new X500DistinguishedName(dn);
        await Assert.That(wrongOrder.EquivalentTo(name, X500NameComparer.Values)).IsFalse();
    }


    [Test]
    [Arguments($"CN={nameof(Equality_With_String)},O=SMMX,C=AU")]
    public async Task Equality_With_String(string dn)
    {
        var rightOrder = new X500NameBuilder()
            .SetCommonName(nameof(Equality_With_String))
            .SetOrganization("SMMX")
            .SetCountry("AU");

        var wrongOrder = new X500NameBuilder()
            .SetOrganization("SMMX")
            .SetCommonName(nameof(Equality_With_String))
            .SetCountry("AU");

        await Assert.That(rightOrder.EquivalentTo(dn, X500NameComparer.Values)).IsTrue();
        await Assert.That(wrongOrder.EquivalentTo(dn, X500NameComparer.ValuesAnyOrder)).IsTrue();
    }


    [Test]
    [Arguments($"CN={nameof(Inequality_With_String)},O=SMMX,C=AU")]
    public async Task Inequality_With_String(string dn)
    {
        var wrongOrder = new X500NameBuilder()
            .SetOrganization("SMMX")
            .SetCommonName(nameof(Inequality_With_String))
            .SetCountry("AU");

        await Assert.That(wrongOrder.EquivalentTo(dn, X500NameComparer.Values)).IsFalse();
    }


    [Test]
    public async Task Equals_Null_ReturnsFalse()
    {
        var builder = new X500NameBuilder().SetCommonName("Null Test");

        await Assert.That(builder.Equals((X500DistinguishedName?)null)).IsFalse();
        await Assert.That(builder.Equals((string?)null)).IsFalse();
    }


    [Test]
    public async Task Equals_ItsOwnEncodedName_ReturnsTrue()
    {
        var builder = new X500NameBuilder().SetCommonName("Example").SetCountry("AU");

        await Assert.That(builder.Equals(builder.Create())).IsTrue();
    }


    [Test]
    public async Task Equals_ADifferentName_ReturnsFalse()
    {
        var builder = new X500NameBuilder().SetCommonName("Example");

        await Assert.That(builder.Equals(new X500NameBuilder().SetCommonName("Other").Create())).IsFalse();
    }


    /// <summary>Round-tripping a string preserves each value's encoding, so a builder read from one equals
    /// it. Contrast <see cref="Equals_SameCharactersDifferentStringType_ReturnsFalse"/>.</summary>
    [Test]
    public async Task Equals_TheStringItWasBuiltFrom_ReturnsTrue()
    {
        var builder = new X500NameBuilder("CN=Example,C=AU");

        await Assert.That(builder.Equals("CN=Example,C=AU")).IsTrue();
    }


    /// <summary>Equality with a name or a string compares values, so the ASN.1 string type does not count.</summary>
    [Test]
    public async Task Equals_SameCharactersDifferentStringType_ReturnsTrue()
    {
        var builder = new X500NameBuilder().Add(Oids.GivenNameOid, UniversalTagNumber.PrintableString, "Example");
        var other = new X500NameBuilder($"{Oids.GivenName}=Example");

        await Assert.That(builder.Equals($"{Oids.GivenName}=Example")).IsTrue();
        await Assert.That(builder.Equals(other.Create())).IsTrue();
        await Assert.That(builder.Equals(other)).IsFalse();
    }


    [Test]
    public async Task EqualityOperators_AgainstAStringOrADistinguishedName_CompareValuesInEitherOrder()
    {
        var builder = new X500NameBuilder("CN=Example,S=Queensland");
        using var cert = new CertificateBuilder().SetSubject(builder).Create();
        var other = new X500NameBuilder("CN=Other");

        await Assert.That(cert.Subject == builder).IsTrue();
        await Assert.That(builder == cert.Subject).IsTrue();
        await Assert.That(cert.SubjectName == builder).IsTrue();
        await Assert.That(builder == cert.SubjectName).IsTrue();
        await Assert.That(cert.Subject != builder).IsFalse();
        await Assert.That(builder != cert.SubjectName).IsFalse();
        await Assert.That(cert.Subject == other).IsFalse();
        await Assert.That(other != cert.Subject).IsTrue();
        await Assert.That(other == cert.SubjectName).IsFalse();
        await Assert.That(cert.SubjectName != other).IsTrue();
    }


    [Test]
    public async Task EqualityOperators_WithNull_AreEqualOnlyWhenBothSidesAre()
    {
        X500NameBuilder? none = null;
        var builder = new X500NameBuilder();

        await Assert.That(none == (string?)null).IsTrue();
        await Assert.That((X500DistinguishedName?)null == none).IsTrue();
        await Assert.That(builder == (string?)null).IsFalse();
        await Assert.That((string?)null == builder).IsFalse();
        await Assert.That(builder == (X500DistinguishedName?)null).IsFalse();
    }


    [Test]
    public async Task EquivalentTo_ByDefault_TheOrderOfRelativeNamesCounts()
    {
        var a = new X500NameBuilder().SetCommonName("x").SetOrganization("y");
        var b = new X500NameBuilder().SetOrganization("y").SetCommonName("x");

        await Assert.That(a.EquivalentTo(b)).IsFalse();
        await Assert.That(a.EquivalentTo(b.Create())).IsFalse();
        await Assert.That(a.EquivalentTo(b, X500NameComparer.ValuesAnyOrder)).IsTrue();
    }


    /// <summary>A comparer that is not an <see cref="X500NameComparer"/> takes the overload that requires one.</summary>
    [Test]
    public async Task EquivalentTo_WithAnyOtherComparer_UsesIt()
    {
        var anyName = EqualityComparer<X500DistinguishedName>.Create((_, _) => true, _ => 0);
        var builder = new X500NameBuilder().SetCommonName("x");
        var other = new X500NameBuilder().SetCommonName("y");

        await Assert.That(builder.EquivalentTo(other)).IsFalse();
        await Assert.That(builder.EquivalentTo(other, anyName)).IsTrue();
        await Assert.That(builder.EquivalentTo(other.Create(), anyName)).IsTrue();
        await Assert.That(builder.EquivalentTo("CN=y", anyName)).IsTrue();
        await Assert.That(builder.EquivalentTo("not a name", anyName)).IsFalse();
    }


    [Test]
    public async Task EquivalentTo_WithNullInterfaceComparer_Throws()
    {
        var builder = new X500NameBuilder().SetCommonName("x");
        IEqualityComparer<X500DistinguishedName> none = null!;

        await Assert.That(() => builder.EquivalentTo(builder, none)).ThrowsExactly<ArgumentNullException>();
        await Assert.That(() => builder.EquivalentTo(builder.Create(), none)).ThrowsExactly<ArgumentNullException>();
        await Assert.That(() => builder.EquivalentTo("CN=x", none)).ThrowsExactly<ArgumentNullException>();
    }


    [Test]
    public async Task EquivalentTo_WithALiteralNullComparer_DefaultsToValues()
    {
        var builder = new X500NameBuilder().SetCommonName("x").SetOrganization("y");

        await Assert.That(builder.EquivalentTo("CN=x,O=y", null)).IsTrue();
        await Assert.That(builder.EquivalentTo("O=y,CN=x", null)).IsFalse();
    }


    [Test]
    public async Task Set_AnExistingValue_KeepsItsPosition()
    {
        var builder = new X500NameBuilder().SetCommonName("x").SetOrganization("y").SetCountry("AU");

        var result = builder.SetCommonName("z");

        await Assert.That(result.ToRfc4514String()).IsEqualTo("CN=z,O=y,C=AU");
        await Assert.That(result.EquivalentTo("CN=z,O=y,C=AU")).IsTrue();
    }


    [Test]
    public async Task Set_AValueNotYetPresent_IsAppended()
    {
        var result = new X500NameBuilder().SetCommonName("x").SetOrganization("y").SetCountry("AU");

        await Assert.That(result.ToRfc4514String()).IsEqualTo("CN=x,O=y,C=AU");
    }


    [Test]
    public async Task Set_SeveralValues_ReplaceTheOldOnesAtTheFirstPosition()
    {
        var builder = new X500NameBuilder()
            .SetCommonName("x")
            .AddOrganizationalUnits("a", "b")
            .SetCountry("AU");

        var result = builder.SetOrganizationalUnits("c", "d", "e");

        await Assert.That(result.ToRfc4514String()).IsEqualTo("CN=x,OU=c,OU=d,OU=e,C=AU");
    }


    [Test]
    public async Task Set_WithNoValues_RemovesTheOldOnesAndKeepsTheRestInOrder()
    {
        var builder = new X500NameBuilder().SetCommonName("x").SetOrganization("y").SetCountry("AU");

        await Assert.That(builder.Set(Oids.OrganizationOid).ToRfc4514String()).IsEqualTo("CN=x,C=AU");
    }


    [Test]
    public async Task Set_AValueInAMultiValuedName_KeepsTheOtherAttributesAndFollowsThem()
    {
        var builder = new X500NameBuilder("CN=x+OU=a,O=y");

        var result = builder.SetCommonName("z");

        await Assert.That(result.ToRfc4514String()).IsEqualTo("OU=a,CN=z,O=y");
    }


    [Test]
    public async Task EquivalentTo_RepeatedRelativeDistinguishedNames_ComparesMultiplicity()
    {
        var twice = new X500NameBuilder().AddOrganizationalUnits("Eng", "Eng");
        var alsoTwice = new X500NameBuilder().AddOrganizationalUnits("Eng", "Eng");
        var once = new X500NameBuilder().AddOrganizationalUnit("Eng");

        //A repeated RDN is not the same as a single one: the comparison counts occurrences
        await Assert.That(twice.EquivalentTo(alsoTwice)).IsTrue();
        await Assert.That(twice.EquivalentTo(once)).IsFalse();
        await Assert.That(once.EquivalentTo(twice)).IsFalse();
    }


    [Test]
    public async Task Getters_ReturnTheMatchingRelativeDistinguishedNameValues()
    {
        //SetEmail is obsolete in favour of a SAN rfc822Name, but the getter still has to read
        //an emailAddress RDN that an existing name carries
#pragma warning disable CS0618 // Type or member is obsolete
        var builder = new X500NameBuilder()
            .SetCommonName("Common")
            .SetOrganization("Org")
            .SetCountry("AU")
            .SetLocality("Brisbane")
            .SetState("QLD")
            .SetPostalCode("4000")
            .SetStreetAddress("1 Example St")
            .SetPhoneNumber("+61700000000")
            .SetUserId("uid-1")
            .SetSerialNumber("SN-1")
            .SetGivenName("Given")
            .SetSurname("Sur")
            .SetTitle("Title")
            .SetDistinguishedNameQualifier("Qualifier")
            .SetEmail("user@example.com")
            .AddOrganizationalUnits("Eng", "Ops")
            .AddDomainComponents("example", "com");
#pragma warning restore CS0618 // Type or member is obsolete

        await Assert.That(builder.GetCommonName()).IsEqualTo("Common");
        await Assert.That(builder.GetOrganization()).IsEqualTo("Org");
        await Assert.That(builder.GetCountry()).IsEqualTo("AU");
        await Assert.That(builder.GetLocality()).IsEqualTo("Brisbane");
        await Assert.That(builder.GetState()).IsEqualTo("QLD");
        await Assert.That(builder.GetPostalCode()).IsEqualTo("4000");
        await Assert.That(builder.GetStreetAddress()).IsEqualTo("1 Example St");
        await Assert.That(builder.GetPhoneNumber()).IsEqualTo("+61700000000");
        await Assert.That(builder.GetUserId()).IsEqualTo("uid-1");
        await Assert.That(builder.GetSerialNumber()).IsEqualTo("SN-1");
        await Assert.That(builder.GetGivenName()).IsEqualTo("Given");
        await Assert.That(builder.GetSurname()).IsEqualTo("Sur");
        await Assert.That(builder.GetTitle()).IsEqualTo("Title");
        await Assert.That(builder.GetDistinguishedNameQualifier()).IsEqualTo("Qualifier");
        await Assert.That(builder.GetEmail()).IsEqualTo("user@example.com");

        //The multi-valued getters return every match, in order, rather than only the first
        await Assert.That(builder.GetOrganizationalUnits()).IsEquivalentTo(["Eng", "Ops"]);
        await Assert.That(builder.GetDomainComponents()).IsEquivalentTo(["example", "com"]);
    }


    [Test]
    public async Task Getters_ReturnNullOrEmptyWhenAbsent()
    {
        var builder = new X500NameBuilder();

        await Assert.That(builder.GetCommonName()).IsNull();
        await Assert.That(builder.GetEmail()).IsNull();
        await Assert.That(builder.GetOrganizationalUnits()).IsEmpty();
    }


    [Test]
    public async Task Remove_DropsEveryRelativeDistinguishedNameWithThatOid()
    {
        var builder = new X500NameBuilder()
            .SetCommonName("Common")
            .AddOrganizationalUnits("Eng", "Ops");

        var byOid = builder.Remove(Oids.OrganizationalUnitOid);
        var byString = builder.Remove(Oids.OrganizationalUnitOid.Value!);

        await Assert.That(byOid.GetOrganizationalUnits()).IsEmpty();
        await Assert.That(byOid.GetCommonName()).IsEqualTo("Common");
        await Assert.That(byString.GetOrganizationalUnits()).IsEmpty();

        //The builder is immutable, so the original still holds both units
        await Assert.That(builder.GetOrganizationalUnits()).IsEquivalentTo(["Eng", "Ops"]);
    }


    [Test]
    public async Task EquivalentTo_SameCountDifferentValues_IsFalse()
    {
        var a = new X500NameBuilder().SetCommonName("A");
        var b = new X500NameBuilder().SetCommonName("B");

        await Assert.That(a.EquivalentTo(b)).IsFalse();
        await Assert.That(b.EquivalentTo(a)).IsFalse();
    }


    /// <summary>
    /// Same length and same set of OIDs and values, but different multiplicities, so some per-key
    /// tallies land on zero and others do not. Equivalence requires every tally to be zero.
    /// </summary>
    [Test]
    public async Task EquivalentTo_SameValuesWithDifferentMultiplicities_IsFalse()
    {
        var a = new X500NameBuilder().AddOrganizationalUnits("A", "A", "B", "C");
        var b = new X500NameBuilder().AddOrganizationalUnits("A", "B", "B", "C");

        await Assert.That(a.EquivalentTo(b)).IsFalse();
        await Assert.That(b.EquivalentTo(a)).IsFalse();
    }


    [Test]
    public async Task Add_WithoutAnEncoding_DefaultsToUtf8String()
    {
        var ou = Oids.OrganizationalUnitOid;
        var expected = new[] {
            (ou, UniversalTagNumber.UTF8String, "Eng"),
            (ou, UniversalTagNumber.UTF8String, "Ops")
        };

        //By Oid instance and by OID value string, which are the two overloads that take no encoding
        await Assert
            .That(GetAttributes(new X500NameBuilder().Add(ou, "Eng", "Ops")))
            .IsEquivalentTo(expected, X500RdnTupleComparer, CollectionOrdering.Matching);

        await Assert
            .That(GetAttributes(new X500NameBuilder().Add(ou.Value!, "Eng", "Ops")))
            .IsEquivalentTo(expected, X500RdnTupleComparer, CollectionOrdering.Matching);
    }


    [Test]
    public async Task Set_ByOid_ReplacesOnlyTheMatchingAttributes()
    {
        var ou = Oids.OrganizationalUnitOid;

        //An explicit encoding, given the OID as a string
        var withEncoding = new X500NameBuilder()
            .SetCommonName("Common")
            .AddOrganizationalUnits("old", "units")
            .Set(ou.Value!, UniversalTagNumber.PrintableString, "Eng", "Ops");

        await Assert.That(withEncoding.GetOrganizationalUnits()).IsEquivalentTo(["Eng", "Ops"], CollectionOrdering.Matching);
        await Assert.That(withEncoding.GetCommonName()).IsEqualTo("Common");
        await Assert
            .That(GetAttributes(withEncoding).Where(x => x.OID.Value == ou.Value).Select(x => x.ValueEncoding))
            .IsEquivalentTo([UniversalTagNumber.PrintableString, UniversalTagNumber.PrintableString], CollectionOrdering.Matching);

        //The default encoding, given the OID as a string and as an Oid instance
        var byString = new X500NameBuilder().AddOrganizationalUnits("old", "units").Set(ou.Value!, "Eng", "Ops");
        var byOid = new X500NameBuilder().AddOrganizationalUnits("old", "units").Set(ou, "Eng", "Ops");

        foreach (var builder in new[] { byString, byOid }) {
            await Assert.That(builder.GetOrganizationalUnits()).IsEquivalentTo(["Eng", "Ops"], CollectionOrdering.Matching);
            await Assert
                .That(GetAttributes(builder).Select(x => x.ValueEncoding))
                .IsEquivalentTo([UniversalTagNumber.UTF8String, UniversalTagNumber.UTF8String], CollectionOrdering.Matching);
        }
    }


    /// <summary>
    /// Reading a name back reads each RDN's value encoding out of its DER, so a round-trip through
    /// <see cref="X500DistinguishedName"/> has to return every attribute type with the encoding it went in
    /// with. Country and emailAddress are the two RFC 5280 pins down, so they are asserted outright.
    /// </summary>
    [Test]
    public async Task RoundTrip_PreservesTheOidAndValueEncodingOfEveryAttributeType()
    {
#pragma warning disable CS0618 // SetEmail is obsolete, but emailAddress is one of the types the lookup knows
        var original = new X500NameBuilder()
            .SetEmail("someone@example.com")
            .SetCommonName("Round Trip")
            .SetCountry("AU")
            .SetLocality("Sydney")
            .SetState("NSW")
            .SetOrganization("Acme")
            .SetOrganizationalUnits("Engineering");
#pragma warning restore CS0618

        var roundTripped = new X500NameBuilder(original.Create());

        await Assert
            .That(GetAttributes(roundTripped))
            .IsEquivalentTo(GetAttributes(original), X500RdnTupleComparer);

        //Country and email carry the encodings RFC 5280 requires, so they are not merely echoed defaults
        await Assert
            .That(EncodingOf(roundTripped, Oids.CountryOrRegionNameOid))
            .IsEqualTo(UniversalTagNumber.PrintableString);

        await Assert
            .That(EncodingOf(roundTripped, Oids.EmailAddressOid))
            .IsEqualTo(UniversalTagNumber.IA5String);
    }


    private static UniversalTagNumber EncodingOf(X500NameBuilder builder, Oid oid)
        => GetAttributes(builder).Single(x => x.OID.Value == oid.Value).ValueEncoding;


    private static IEnumerable<(Oid OID, UniversalTagNumber ValueEncoding, string Value)> GetAttributes(X500NameBuilder builder)
        => builder.RelativeDistinguishedNames
            .SelectMany(x => x)
            .Select(x => (x.OID, x.ValueEncoding, x.Value!));


    private static readonly IEqualityComparer<(Oid, UniversalTagNumber, string)> X500RdnTupleComparer
        = new DelegateEqualityComparer<(Oid OID, UniversalTagNumber ValueEncoding, string Value)>(
            (x, y) =>
                x.OID.Value == y.OID.Value &&
                x.ValueEncoding == y.ValueEncoding &&
                x.Value == y.Value
        );
}
