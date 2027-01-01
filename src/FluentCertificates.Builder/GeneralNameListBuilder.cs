using System.Collections.Immutable;
using System.Formats.Asn1;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using FluentCertificates.Internals.GeneralNames;

namespace FluentCertificates;

/// <summary>
/// Provides a builder for constructing a list of <see cref="GeneralName"/> objects,
/// commonly used for X.509 Subject Alternative Name and Name Constraints extensions.
/// </summary>
public record GeneralNameListBuilder
{
    /// <summary>
    /// Creates a list of the <see cref="GeneralName"/> entries added so far.
    /// </summary>
    /// <returns>A list containing all added <see cref="GeneralName"/> instances.</returns>
    public ImmutableList<GeneralName> Create()
        => NameConstraints;

    
    /// <summary>
    /// Adds an RFC822 (email) name to the list.
    /// </summary>
    /// <param name="emailAddress">The email address to add.</param>
    /// <returns>A new <see cref="GeneralNameListBuilder"/> with the email address added.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="emailAddress"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><paramref name="emailAddress"/> contains a non-ASCII or control character, is longer than 254 characters, or has a local part longer than 64.</exception>
    public GeneralNameListBuilder AddEmailAddress(string emailAddress)
        => Add(new Rfc822NameAsn(emailAddress));

    
    /// <summary>
    /// Adds multiple RFC822 (email) names to the list.
    /// </summary>
    /// <param name="emailAddresses">The email addresses to add.</param>
    /// <returns>A new <see cref="GeneralNameListBuilder"/> with the email addresses added.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="emailAddresses"/> or an address in it is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">An address contains a non-ASCII or control character, is longer than 254 characters, or has a local part longer than 64.</exception>
    public GeneralNameListBuilder AddEmailAddresses(params IEnumerable<string> emailAddresses)
    {
        ArgumentNullException.ThrowIfNull(emailAddresses);
        return AddRange(emailAddresses.Select(x => new Rfc822NameAsn(x)));
    }
    
    
    /// <summary>
    /// Adds a DNS name to the list.
    /// </summary>
    /// <param name="dnsName">The DNS name to add.</param>
    /// <returns>A new <see cref="GeneralNameListBuilder"/> with the DNS name added.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="dnsName"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><paramref name="dnsName"/> contains a non-ASCII or control character, is longer than 253 characters, or has a label longer than 63.</exception>
    public GeneralNameListBuilder AddDnsName(string dnsName)
        => Add(new DnsNameAsn(dnsName));

    
    /// <summary>
    /// Adds multiple DNS names to the list.
    /// </summary>
    /// <param name="dnsNames">The DNS names to add.</param>
    /// <returns>A new <see cref="GeneralNameListBuilder"/> with the DNS names added.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="dnsNames"/> or a name in it is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">A name contains a non-ASCII or control character, is longer than 253 characters, or has a label longer than 63.</exception>
    public GeneralNameListBuilder AddDnsNames(params IEnumerable<string> dnsNames)
    {
        ArgumentNullException.ThrowIfNull(dnsNames);
        return AddRange(dnsNames.Select(x => new DnsNameAsn(x)));
    }

    
    /// <summary>
    /// Adds a URI to the list.
    /// </summary>
    /// <param name="uri">The URI to add.</param>
    /// <returns>A new <see cref="GeneralNameListBuilder"/> with the URI added.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="uri"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><paramref name="uri"/> is a relative <see cref="Uri"/>.</exception>
    public GeneralNameListBuilder AddUri(Uri uri)
        => Add(CreateUriName(uri, nameof(uri)));
    
    
    /// <summary>
    /// Adds multiple URIs to the list.
    /// </summary>
    /// <param name="uris">The URIs to add.</param>
    /// <returns>A new <see cref="GeneralNameListBuilder"/> with the URIs added.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="uris"/> or a URI in it is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">A URI is a relative <see cref="Uri"/>.</exception>
    public GeneralNameListBuilder AddUris(params IEnumerable<Uri> uris)
    {
        ArgumentNullException.ThrowIfNull(uris);
        return AddRange(uris.Select(x => CreateUriName(x, nameof(uris))));
    }
    
    
    /// <summary>
    /// Adds an IP address (as a string) and an optional subnet mask (as a string) to the list.
    /// </summary>
    /// <param name="ipAddress">The IP address to add, in string format.</param>
    /// <param name="subnetMask">The optional subnet mask to add, in string format. If null, no subnet mask is used.</param>
    /// <returns>A new <see cref="GeneralNameListBuilder"/> with the IP address (and optional subnet mask) added.</returns>
    /// <exception cref="FormatException"><paramref name="ipAddress"/> or <paramref name="subnetMask"/> is not a valid IP address.</exception>
    /// <exception cref="ArgumentException"><paramref name="subnetMask"/> is not of the same address family as <paramref name="ipAddress"/>.</exception>
    public GeneralNameListBuilder AddIPAddress(string ipAddress, string? subnetMask = null)
        => Add(new IPAddressNameAsn(IPAddress.Parse(ipAddress), subnetMask != null ? IPAddress.Parse(subnetMask) : null));

    
    /// <summary>
    /// Adds an IP address (optionally with subnet mask) to the list.
    /// </summary>
    /// <param name="ipAddress">The IP address to add.</param>
    /// <param name="subnetMask">The optional subnet mask.</param>
    /// <returns>A new <see cref="GeneralNameListBuilder"/> with the IP address added.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="ipAddress"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><paramref name="subnetMask"/> is not of the same address family as <paramref name="ipAddress"/>.</exception>
    public GeneralNameListBuilder AddIPAddress(IPAddress ipAddress, IPAddress? subnetMask = null)
        => Add(new IPAddressNameAsn(ipAddress, subnetMask));


    /// <summary>
    /// Adds multiple IP addresses (as strings) to the list. Subnet masks are not supported in this method.
    /// </summary>
    /// <param name="ipAddresses">The IP addresses to add, each in string format.</param>
    /// <returns>A new <see cref="GeneralNameListBuilder"/> with the IP addresses added.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="ipAddresses"/> or an address in it is <see langword="null"/>.</exception>
    /// <exception cref="FormatException">An address is not a valid IP address.</exception>
    public GeneralNameListBuilder AddIPAddresses(params IEnumerable<string> ipAddresses)
    {
        ArgumentNullException.ThrowIfNull(ipAddresses);
        return AddRange(ipAddresses.Select(x => new IPAddressNameAsn(IPAddress.Parse(x))));
    }


    /// <summary>
    /// Adds multiple IP addresses to the list. Subnet masks are not supported in this method.
    /// </summary>
    /// <param name="ipAddresses">The IP addresses to add.</param>
    /// <returns>A new <see cref="GeneralNameListBuilder"/> with the IP addresses added.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="ipAddresses"/> or an address in it is <see langword="null"/>.</exception>
    public GeneralNameListBuilder AddIPAddresses(params IEnumerable<IPAddress> ipAddresses)
    {
        ArgumentNullException.ThrowIfNull(ipAddresses);
        return AddRange(ipAddresses.Select(x => new IPAddressNameAsn(x)));
    }


    /// <summary>
    /// Adds an <c>otherName</c> to the list, whose value is supplied already encoded.
    /// </summary>
    /// <param name="typeId">The OID naming the kind of name being added.</param>
    /// <param name="derEncodedValue">The DER encoding of the value, including its own tag and length.</param>
    /// <returns>A new <see cref="GeneralNameListBuilder"/> with the name added.</returns>
    /// <remarks>An <c>otherName</c>'s value may be any ASN.1 type, chosen by <paramref name="typeId"/>, so the
    /// caller owns its encoding and its correctness. <see cref="AddUserPrincipalName"/> covers the one case
    /// where the OID fixes the value to a string.</remarks>
    /// <exception cref="ArgumentNullException"><paramref name="typeId"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><paramref name="typeId"/> has no value, or
    /// <paramref name="derEncodedValue"/> is not exactly one DER-encoded value.</exception>
    public GeneralNameListBuilder AddOtherName(Oid typeId, ReadOnlySpan<byte> derEncodedValue)
    {
        var oidValue = GetOidValue(typeId, nameof(typeId));
        ThrowIfNotOneDerValue(derEncodedValue, nameof(derEncodedValue));
        return Add(new OtherNameAsn(oidValue, derEncodedValue));
    }


    /// <summary>
    /// Adds multiple <c>otherName</c> entries to the list, each value supplied already encoded.
    /// </summary>
    /// <param name="otherNames">The names to add, each an OID paired with the DER encoding of its value.</param>
    /// <returns>A new <see cref="GeneralNameListBuilder"/> with the names added.</returns>
    /// <exception cref="ArgumentNullException">An OID is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">An OID has no value, or a value is null or not exactly one DER-encoded value.</exception>
    public GeneralNameListBuilder AddOtherNames(params IEnumerable<(Oid TypeId, byte[] Value)> otherNames)
        => AddRange(otherNames.Select(x => {
            var oidValue = GetOidValue(x.TypeId, nameof(otherNames));
            ThrowIfNotOneDerValue(x.Value, nameof(otherNames));
            return new OtherNameAsn(oidValue, x.Value);
        }));


    /// <summary>
    /// Adds a User Principal Name to the list, as the <c>otherName</c> form Active Directory reads.
    /// </summary>
    /// <param name="upn">The user principal name, such as <c>user@corp.example</c>.</param>
    /// <returns>A new <see cref="GeneralNameListBuilder"/> with the name added.</returns>
    /// <remarks>The name is encoded under OID <c>1.3.6.1.4.1.311.20.2.3</c> with a UTF8String value, which is
    /// the pairing Windows expects.</remarks>
    /// <exception cref="ArgumentNullException"><paramref name="upn"/> is <see langword="null"/>.</exception>
    public GeneralNameListBuilder AddUserPrincipalName(string upn)
        => Add(new OtherNameAsn(Oids.UserPrincipalName, EncodeUtf8String(upn, nameof(upn))));


    /// <summary>
    /// Adds multiple User Principal Names to the list.
    /// </summary>
    /// <param name="upns">The user principal names to add.</param>
    /// <returns>A new <see cref="GeneralNameListBuilder"/> with the names added.</returns>
    /// <exception cref="ArgumentNullException">A name is <see langword="null"/>.</exception>
    public GeneralNameListBuilder AddUserPrincipalNames(params IEnumerable<string> upns)
        => AddRange(upns.Select(x => new OtherNameAsn(Oids.UserPrincipalName, EncodeUtf8String(x, nameof(upns)))));


    /// <summary>
    /// Adds a <c>directoryName</c> to the list.
    /// </summary>
    /// <param name="name">The X.500 name to add.</param>
    /// <returns>A new <see cref="GeneralNameListBuilder"/> with the name added.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="name"/> is <see langword="null"/>.</exception>
    public GeneralNameListBuilder AddDirectoryName(X500DistinguishedName name)
        => Add(CreateDirectoryName(name, nameof(name)));


    /// <summary>
    /// Adds a <c>directoryName</c> to the list.
    /// </summary>
    /// <param name="name">A builder for the X.500 name to add.</param>
    /// <returns>A new <see cref="GeneralNameListBuilder"/> with the name added.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="name"/> is <see langword="null"/>.</exception>
    public GeneralNameListBuilder AddDirectoryName(X500NameBuilder name)
    {
        ArgumentNullException.ThrowIfNull(name);
        return AddDirectoryName(name.Create());
    }


    /// <summary>
    /// Adds a <c>directoryName</c> to the list, parsed from its string form.
    /// </summary>
    /// <param name="name">The X.500 name to add, in a form <see cref="X500NameBuilder(string)"/> reads, such as <c>CN=Example,O=Example Org</c>.</param>
    /// <returns>A new <see cref="GeneralNameListBuilder"/> with the name added.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="name"/> is <see langword="null"/>.</exception>
    /// <exception cref="FormatException"><paramref name="name"/> is not a distinguished name <see cref="X500NameBuilder(string)"/> reads.</exception>
    public GeneralNameListBuilder AddDirectoryName(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        return AddDirectoryName(new X500NameBuilder(name).Create());
    }


    /// <summary>
    /// Adds a <c>directoryName</c> to the list, built by the supplied function.
    /// </summary>
    /// <param name="configureName">A function to configure the X.500 name.</param>
    /// <returns>A new <see cref="GeneralNameListBuilder"/> with the name added.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="configureName"/> is <see langword="null"/>.</exception>
    /// <exception cref="InvalidOperationException"><paramref name="configureName"/> returned <see langword="null"/>.</exception>
    public GeneralNameListBuilder AddDirectoryName(Func<X500NameBuilder, X500NameBuilder> configureName)
    {
        ArgumentNullException.ThrowIfNull(configureName);
        var name = configureName(new X500NameBuilder())
            ?? throw new InvalidOperationException($"{nameof(configureName)} returned null.");
        return AddDirectoryName(name);
    }


    /// <summary>
    /// Adds multiple <c>directoryName</c> entries to the list.
    /// </summary>
    /// <param name="names">The X.500 names to add.</param>
    /// <returns>A new <see cref="GeneralNameListBuilder"/> with the names added.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="names"/> or a name in it is <see langword="null"/>.</exception>
    public GeneralNameListBuilder AddDirectoryNames(params IEnumerable<X500DistinguishedName> names)
    {
        ArgumentNullException.ThrowIfNull(names);
        return AddRange(names.Select(x => CreateDirectoryName(x, nameof(names))));
    }


    /// <summary>
    /// Adds multiple <c>directoryName</c> entries to the list.
    /// </summary>
    /// <param name="names">Builders for the X.500 names to add.</param>
    /// <returns>A new <see cref="GeneralNameListBuilder"/> with the names added.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="names"/> or a builder in it is <see langword="null"/>.</exception>
    public GeneralNameListBuilder AddDirectoryNames(params IEnumerable<X500NameBuilder> names)
    {
        ArgumentNullException.ThrowIfNull(names);
        return AddRange(names.Select(x => {
            ArgumentNullException.ThrowIfNull(x, nameof(names));
            return CreateDirectoryName(x.Create(), nameof(names));
        }));
    }


    /// <summary>
    /// Adds multiple <c>directoryName</c> entries to the list, each parsed from its string form.
    /// </summary>
    /// <param name="names">The X.500 names to add.</param>
    /// <returns>A new <see cref="GeneralNameListBuilder"/> with the names added.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="names"/> or a name in it is <see langword="null"/>.</exception>
    public GeneralNameListBuilder AddDirectoryNames(params IEnumerable<string> names)
    {
        ArgumentNullException.ThrowIfNull(names);
        return AddRange(names.Select(x => {
            ArgumentNullException.ThrowIfNull(x, nameof(names));
            return CreateDirectoryName(new X500NameBuilder(x).Create(), nameof(names));
        }));
    }


    /// <summary>
    /// Adds a <c>registeredID</c> to the list.
    /// </summary>
    /// <param name="oid">The OID to add.</param>
    /// <returns>A new <see cref="GeneralNameListBuilder"/> with the name added.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="oid"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><paramref name="oid"/> has no value.</exception>
    public GeneralNameListBuilder AddRegisteredId(Oid oid)
        => Add(new RegisteredIdNameAsn(GetOidValue(oid, nameof(oid))));


    /// <summary>
    /// Adds multiple <c>registeredID</c> entries to the list.
    /// </summary>
    /// <param name="oids">The OIDs to add.</param>
    /// <returns>A new <see cref="GeneralNameListBuilder"/> with the names added.</returns>
    /// <exception cref="ArgumentNullException">An OID is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">An OID has no value.</exception>
    public GeneralNameListBuilder AddRegisteredIds(params IEnumerable<Oid> oids)
        => AddRange(oids.Select(x => new RegisteredIdNameAsn(GetOidValue(x, nameof(oids)))));


    /// <summary>
    /// Implicitly converts a <see cref="GeneralNameListBuilder"/> instance to an <see cref="ImmutableList{GeneralName}"/>.
    /// This allows a <see cref="GeneralNameListBuilder"/> to be used wherever an <see cref="ImmutableList{GeneralName}"/> is expected,
    /// by returning the list of <see cref="GeneralName"/> objects built by the builder.
    /// </summary>
    /// <param name="builder">The <see cref="GeneralNameListBuilder"/> instance to convert.</param>
    /// <returns>An <see cref="ImmutableList{GeneralName}"/> containing all added <see cref="GeneralName"/> instances.</returns>
    public static implicit operator ImmutableList<GeneralName>(GeneralNameListBuilder builder)
        => builder.Create();

    
    /// <summary>
    /// Adds a <see cref="GeneralName"/> to the list.
    /// </summary>
    /// <param name="generalNameConstraint">The general name to add.</param>
    /// <returns>A new <see cref="GeneralNameListBuilder"/> with the general name added.</returns>
    private GeneralNameListBuilder Add(GeneralName generalNameConstraint)
        => this with {
            NameConstraints = NameConstraints.Add(generalNameConstraint)
        };

    
    /// <summary>
    /// Adds a range of <see cref="GeneralName"/> objects to the list.
    /// </summary>
    /// <param name="generalNameConstraints">The general names to add.</param>
    /// <returns>A new <see cref="GeneralNameListBuilder"/> with the general names added.</returns>
    private GeneralNameListBuilder AddRange(IEnumerable<GeneralName> generalNameConstraints)
        => this with {
            NameConstraints = NameConstraints.AddRange(generalNameConstraints)
        };


    /// <summary>Returns a <c>directoryName</c> for an X.500 name, rejecting a null one.</summary>
    /// <param name="name">The name to wrap.</param>
    /// <param name="paramName">The name of the parameter the X.500 name arrived in.</param>
    /// <returns>The <c>directoryName</c>.</returns>
    private static DirectoryNameAsn CreateDirectoryName(X500DistinguishedName? name, string paramName)
    {
        ArgumentNullException.ThrowIfNull(name, paramName);
        return new DirectoryNameAsn(name);
    }


    /// <summary>Returns a <c>uniformResourceIdentifier</c> for a URI, rejecting a null or relative one.</summary>
    /// <param name="uri">The URI to wrap.</param>
    /// <param name="paramName">The name of the parameter the URI arrived in.</param>
    /// <returns>The <c>uniformResourceIdentifier</c>.</returns>
    private static UriNameAsn CreateUriName(Uri? uri, string paramName)
    {
        ArgumentNullException.ThrowIfNull(uri, paramName);
        //The name is written from AbsoluteUri, which a relative Uri does not have
        return uri.IsAbsoluteUri
            ? new UriNameAsn(uri)
            : throw new ArgumentException("A URI name must be an absolute URI.", paramName);
    }


    /// <summary>Throws unless the bytes are exactly one DER-encoded value, with nothing before or after it.</summary>
    /// <param name="value">The bytes to check. A null array reads as empty.</param>
    /// <param name="paramName">The name of the parameter the bytes arrived in.</param>
    /// <remarks>Only the outer tag and length are checked. What a value's content means depends on its type,
    /// which is not known here.</remarks>
    private static void ThrowIfNotOneDerValue(ReadOnlySpan<byte> value, string paramName)
    {
        int bytesConsumed;
        try {
            AsnDecoder.ReadEncodedValue(value, AsnEncodingRules.DER, out _, out _, out bytesConsumed);
        } catch (AsnContentException ex) {
            throw new ArgumentException("An otherName's value must be one complete DER encoding.", paramName, ex);
        }
        if (bytesConsumed != value.Length) {
            throw new ArgumentException("An otherName's value must be one DER encoding with nothing after it.", paramName);
        }
    }


    /// <summary>Returns an OID's dotted-decimal value, which is the only part of it that can be encoded.</summary>
    /// <param name="oid">The OID to read.</param>
    /// <param name="paramName">The name of the parameter the OID arrived in.</param>
    /// <returns>The OID's value.</returns>
    private static string GetOidValue(Oid oid, string paramName)
    {
        ArgumentNullException.ThrowIfNull(oid, paramName);
        //An Oid constructed from a friendly name alone, or from nothing, has no value to write
        return oid.Value
            ?? throw new ArgumentException("The OID has no dotted-decimal value to encode.", paramName);
    }


    /// <summary>Encodes a string as a DER UTF8String, tag and length included.</summary>
    /// <param name="value">The string to encode.</param>
    /// <param name="paramName">The name of the parameter the string arrived in.</param>
    /// <returns>The complete DER encoding of the string.</returns>
    private static byte[] EncodeUtf8String(string value, string paramName)
    {
        ArgumentNullException.ThrowIfNull(value, paramName);
        var writer = new AsnWriter(AsnEncodingRules.DER);
        writer.WriteCharacterString(UniversalTagNumber.UTF8String, value);
        return writer.Encode();
    }
    
    
    /// <summary>Determines whether another builder holds the same general names in the same order.</summary>
    /// <param name="other">The other builder to compare.</param>
    /// <returns>True if equal; otherwise, false.</returns>
    /// <remarks>This is the record's value equality, so <see cref="ImmutableList{T}"/>'s reference equality
    /// does not stand in for it.</remarks>
    public virtual bool Equals(GeneralNameListBuilder? other)
        => other is not null
           && other.GetType() == GetType()
           && (ReferenceEquals(this, other) || NameConstraints.SequenceEqual(other.NameConstraints));


    /// <inheritdoc/>
    public override int GetHashCode()
    {
        var hash = new HashCode();
        foreach (var name in NameConstraints) {
            hash.Add(name);
        }
        return hash.ToHashCode();
    }


    /// <summary>
    /// Gets the <see cref="GeneralName"/> entries added so far.
    /// </summary>
    private ImmutableList<GeneralName> NameConstraints { get; init; }
        = ImmutableList<GeneralName>.Empty;
}
