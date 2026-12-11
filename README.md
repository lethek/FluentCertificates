# 📖 FluentCertificates Overview

⚠️ **Note:** while version numbers are v0.x.y, this software is under initial development and there may be breaking changes in its API between minor versions. ⚠️

[![NuGet](https://img.shields.io/nuget/v/FluentCertificates.svg)](https://www.nuget.org/packages/FluentCertificates)
[![Build & Publish](https://github.com/lethek/FluentCertificates/actions/workflows/dotnet.yml/badge.svg)](https://github.com/lethek/FluentCertificates/actions/workflows/dotnet.yml)
[![GitHub license](https://img.shields.io/github/license/lethek/FluentCertificates)](https://github.com/lethek/FluentCertificates/blob/main/LICENSE)

FluentCertificates is a library for creating, finding, and exporting certificates, built around an immutable fluent builder pattern. Use it to generate your own X.509 certificate chains or stand-alone self-signed certificates, or to issue OpenSSH user and host certificates.

## NuGet packages

This project is published in several NuGet packages:

* [FluentCertificates](https://www.nuget.org/packages/FluentCertificates): Top-level package that imports the Builder, Extensions, and Finder packages.
* [FluentCertificates.Common](https://www.nuget.org/packages/FluentCertificates.Common): Types shared by the other packages, including `X500NameComparer` and `Oids`.
* [FluentCertificates.Builder](https://www.nuget.org/packages/FluentCertificates.Builder): Provides `CertificateBuilder` for building certificates and also includes a bunch of convenient extension methods. [Examples below](#certificatebuilder-examples)
* [FluentCertificates.Extensions](https://www.nuget.org/packages/FluentCertificates.Extensions): Provides certificate exporting via `Export()`, plus additional extension methods. [Examples below](#exporting-certificates)
* [FluentCertificates.Finder](https://www.nuget.org/packages/FluentCertificates.Finder): Provides `CertificateFinder` for finding certificates across X509Stores, directories, certificates you already hold, and sources of your own. [Examples below](#certificatefinder-examples)
* [FluentCertificates.Ssh](https://www.nuget.org/packages/FluentCertificates.Ssh): Provides `SshCertificateBuilder` for OpenSSH user and host certificates, plus SSH keys, certificate parsing and key revocation lists. The top-level `FluentCertificates` package does not include it. It depends on [NSec](https://www.nuget.org/packages/NSec.Cryptography), which brings the native libsodium library. [Examples below](#ssh-certificate-examples)

Documentation is incomplete. More examples can be found in the project's [unit tests](https://github.com/lethek/FluentCertificates/tree/main/tests).

## CertificateBuilder examples

`CertificateBuilder` requires the [FluentCertificates.Builder](https://www.nuget.org/packages/FluentCertificates.Builder) package and is found under the `FluentCertificates` namespace.

### Minimum example

_The absolute minimum needed to create a certificate, whether it's useful or not._

```csharp
using var cert = new CertificateBuilder().SetSubject("CN=Example").Create();
```

A name is the one thing you have to supply. A certificate with an empty subject and no Subject
Alternative Name identifies nobody, which RFC 5280 s4.2.1.6 forbids, so the builder refuses it. Naming
the certificate through `SetSubjectAlternativeNames` instead satisfies the rule just as well.

### Create a certificate signing request

_For signing, exporting and passing to a 3rd party CA._

```csharp
//A public & private keypair must be created first, outside of the CertificateBuilder, otherwise you'd have no way to retrieve the private-key used for the new CertificateSigningRequest object
using var keys = RSA.Create();

//Creating a CertificateSigningRequest
var csr = new CertificateBuilder()
    .SetUsage(CertificateUsage.Server)
    .SetSubject(b => b.SetCommonName("*.fake.domain"))
    .SetSubjectAlternativeNames(x => x.AddDnsNames("*.fake.domain", "fake.domain"))
    .SetKeyPair(keys)
    .CreateCertificateSigningRequest();

//The CertificateRequest object is accessible here:
var certRequest = csr.CertificateRequest;

//CSR can be exported to a string
Console.WriteLine(csr.ToPemString());

//Or to a file or StringWriter instance
csr.ExportAsPem("csr.pem");
```

### Issue a certificate from a received CSR

_For acting as the CA at the other end of that exchange._

`UseCertificateSigningRequest` takes the subject name and the public key out of the request and nothing
else. The issuer, validity and usage profile stay yours to decide, so one configured builder can issue from
many requests. The requester keeps the private key, so the certificate comes back without one.

```csharp
//Note: the 'issuer' certificate used must have a private-key attached in order to sign the new certificate
var csr = CertificateSigningRequest.FromPem(File.ReadAllText("csr.pem"));

using var issued = new CertificateBuilder()
    .SetUsage(CertificateUsage.Server)
    .SetIssuer(issuer)
    .UseCertificateSigningRequest(csr)
    .SetSubjectAlternativeNames(x => x.AddDnsName("approved.fake.domain"))
    .SetValidity(TimeSpan.FromDays(90))
    .Create();
```

A requester should not get to dictate their own subject alternative names, extended key usages or basic
constraints unchallenged, so anything the request asked for is discarded unless you say otherwise. To honour
some of it, pass a predicate deciding one extension at a time:

```csharp
//Requested extensions are only readable at all when you ask for them at parse time
var csr = CertificateSigningRequest.FromPem(
    File.ReadAllText("csr.pem"),
    CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions);

using var issued = new CertificateBuilder()
    .SetUsage(CertificateUsage.Server)
    .SetIssuer(issuer)
    .UseCertificateSigningRequest(csr, x => x.Oid?.Value == Oids.SubjectAltName)
    .SetValidity(TimeSpan.FromDays(90))
    .Create();
```

An accepted extension is applied as though you had added it yourself, so it replaces anything already
present under the same OID and overrides what the usage profile would otherwise have generated. The last
call still wins after that: `AddExtension`, `SetCertificatePolicies` and `SetSubjectAlternativeNames` each
displace an accepted extension under their own OID, so you can accept the requester's names and then pin the
ones you actually verified. `SetUsage` does the same for the basic constraints, key usage and extended key
usage its profile generates, `SetPathLength` for basic constraints under `CertificateUsage.CA`, and
`SetKeyPair`, `SetPublicKey` and `SetKeyAlgorithm` for the Subject Key Identifier, so setting any of them
after accepting hands that OID back. The key generated for you when you name no key is the one exception:
it leaves a Subject Key Identifier you added alone. An accepted extension also stays on the
builder that call returns, so issue each
further request from your configured builder rather than from the result of the previous one, or the next
requester inherits the last one's extensions.

`FromPem` and `FromDer` verify the request's signature, which is how a PKCS#10 request proves the requester
holds the private key. Passing `CertificateRequestLoadOptions.SkipSignatureValidation` gives that up.

### Build a self-signed web server certificate

_Using the fluent style:_

```csharp
using var webCert = new CertificateBuilder()
    .SetFriendlyName("Example self-signed web-server certificate")
    .SetUsage(CertificateUsage.Server)
    .SetSubject(b => b.SetCommonName("*.fake.domain"))
    .SetSubjectAlternativeNames(x => x.AddDnsNames("*.fake.domain", "fake.domain"))
    .SetNotAfter(DateTimeOffset.UtcNow.AddMonths(1))
    .Create();
```

_Or alternatively using object initializers (other examples will use fluent style from now on though):_
```csharp
var builder = new CertificateBuilder() {
    FriendlyName = "Example self-signed web-server certificate",
    Usage = CertificateUsage.Server,
    Subject = new X500NameBuilder().SetCommonName("*.fake.domain"),
    NotAfter = DateTimeOffset.UtcNow.AddMonths(1)
};
using var webCert = builder
    .SetSubjectAlternativeNames(x => x.AddDnsNames("*.fake.domain", "fake.domain"))
    .Create();
```

`SubjectAlternativeNames`, `Extensions` and `KeyAlgorithm` have no initializer, because setting each of them
also clears something else and that only happens through the method. Every other property can be set either
way, and the two that discard extensions do so whichever route you take: `Usage` drops the ones its profile
generates, and `PathLength` drops a basic constraints extension under `CertificateUsage.CA`.

### Build a certificate authority (CA)

```csharp
//A CA's expiry date must be later than that of any certificates it will issue
using var issuer = new CertificateBuilder()
    .SetFriendlyName("Example root CA")
    .SetUsage(CertificateUsage.CA)
    .SetSubject(b => b.SetCommonName("Example root CA"))
    .SetNotAfter(DateTimeOffset.UtcNow.AddYears(100))
    .Create();
```

### Build a client-auth certificate signed by a CA

```csharp
//Note: the 'issuer' certificate used must have a private-key attached in order to sign this new certificate
using var clientAuthCert = new CertificateBuilder()
    .SetFriendlyName("Example client-auth certificate")
    .SetUsage(CertificateUsage.Client)
    .SetSubject(b => b.SetCommonName("User: Michael"))
    .SetNotAfter(DateTimeOffset.UtcNow.AddYears(1))
    .SetIssuer(issuer)
    .Create();
```

### Set a validity period from a duration

Without one, a certificate is valid from one hour ago until one hour ahead, so the
[minimum example](#minimum-example) produces a certificate that lasts two hours. The start is backdated to
tolerate clock skew. Set a validity period for anything meant to last.

`SetValidity` sets `NotBefore` and `NotAfter` together. The single-argument overload starts at the
current time; note that it does not backdate the start, so use the two-argument overload if you need
to tolerate clock skew on the verifying machine.

```csharp
using var cert = new CertificateBuilder()
    .SetUsage(CertificateUsage.Server)
    .SetSubject(b => b.SetCommonName("*.fake.domain"))
    .SetValidity(TimeSpan.FromDays(90))
    .Create();

//Backdated by 5 minutes to allow for clock skew
using var skewTolerant = new CertificateBuilder()
    .SetUsage(CertificateUsage.Server)
    .SetSubject(b => b.SetCommonName("*.fake.domain"))
    .SetValidity(DateTimeOffset.UtcNow.AddMinutes(-5), TimeSpan.FromDays(90))
    .Create();
```

### Name a certificate with other kinds of Subject Alternative Name

`SetSubjectAlternativeNames` takes a delegate over a `GeneralNameListBuilder`. The builder is immutable like
the others, and every method has a plural form that takes several values.

|Method|Adds|
|---|---|
|`AddDnsName`, `AddDnsNames`|A `dNSName`, such as `example.com` or `*.example.com`.|
|`AddEmailAddress`, `AddEmailAddresses`|An `rfc822Name`, such as `admin@example.com`.|
|`AddIPAddress`, `AddIPAddresses`|An `iPAddress`, from a string or an `IPAddress`, with an optional subnet mask for a name constraint.|
|`AddUri`, `AddUris`|A `uniformResourceIdentifier`. It must be an absolute `Uri`.|
|`AddUserPrincipalName`, `AddUserPrincipalNames`|A Microsoft UPN, `user@domain`, as an `otherName`. Smart-card logon uses this.|
|`AddOtherName`, `AddOtherNames`|Any other `otherName`, from an `Oid` and a single DER-encoded value.|
|`AddDirectoryName`, `AddDirectoryNames`|A `directoryName`, from an `X500DistinguishedName`, an `X500NameBuilder`, an RFC 4514 string or a delegate over an `X500NameBuilder`.|
|`AddRegisteredId`, `AddRegisteredIds`|A `registeredID`, from an `Oid`.|

```csharp
using var cert = new CertificateBuilder()
    .SetUsage(CertificateUsage.Client)
    .SetSubject(b => b.SetCommonName("Example user"))
    .SetSubjectAlternativeNames(x => x
        .AddEmailAddress("user@fake.domain")
        .AddUserPrincipalName("user@corp.fake.domain")
        .AddUri(new Uri("https://fake.domain/users/42"))
        .AddDirectoryName(b => b.SetCommonName("Example user").SetOrganization("Example Pty Ltd")))
    .SetIssuer(issuer)
    .Create();
```

### Choose a key algorithm

A `KeyAlgorithm` carries its own parameters: a key length for RSA and DSA, a curve for the
elliptic-curve algorithms, a parameter set for the post-quantum ones. There is no separate
`KeyLength` or `ECCurve` to set alongside it, so a curve can never be paired with RSA and a key
length can never be paired with ECDsa. The builder generates ECDsa on nistP384 unless told otherwise.
Each family has its own default: RSA-4096, DSA-1024, nistP384 for ECDsa and ECDH, ML-DSA-87, and ML-KEM-1024.

```csharp
using var rsa = new CertificateBuilder()
    .SetKeyAlgorithm(KeyAlgorithm.RSA(2048))
    .SetSubject(b => b.SetCommonName("Example RSA-2048 certificate"))
    .Create();

using var cert = new CertificateBuilder()
    .SetKeyAlgorithm(KeyAlgorithm.ECDsa(ECCurve.NamedCurves.nistP384))
    .SetSubject(b => b.SetCommonName("Example P-384 certificate"))
    .Create();
```

A key supplied through `SetKeyPair` already carries its own parameters and takes precedence over
anything set here.

### Choose a hash algorithm, RSA padding, serial number and key storage

Four settings shape how a certificate is signed and what comes back. None of them changes what the
certificate says about its holder.

|Method|Default|Effect|
|---|---|---|
|`SetHashAlgorithm`|SHA-384|The hash the signature uses.|
|`SetRSASignaturePadding`|`RSASignaturePadding.Pkcs1`|The padding for an RSA signature. Ignored for every other algorithm.|
|`SetSerialNumberGenerator`|18 bytes, 8 of them random|Supplies the serial number. The delegate runs once for each certificate created.|
|`SetKeyStorageFlags`|`DefaultKeySet`|How the platform stores the private key of the certificate you get back.|

```csharp
using var cert = new CertificateBuilder()
    .SetSubject(b => b.SetCommonName("Example RSA-PSS certificate"))
    .SetHashAlgorithm(HashAlgorithmName.SHA384)
    .SetRSASignaturePadding(RSASignaturePadding.Pss)
    //A leading 0x01 keeps the serial number positive
    .SetSerialNumberGenerator(() => [0x01, .. RandomNumberGenerator.GetBytes(19)])
    .Create();
```

A DSA certificate can only be signed with SHA-1 or SHA-256, so any other hash, including the default,
throws `InvalidOperationException` from `Create()`.

`SetKeyStorageFlags` takes the .NET `X509KeyStorageFlags`, and the flags that matter most are the Windows
ones: whether the key is exportable, whether it is persisted in the key store, and whether it belongs to the
current user or the machine. Anything other than the default makes `Create()` re-load the certificate from
a PKCS#12 export with those flags, so the certificate you get back is not the instance that was signed.

```csharp
using var persisted = new CertificateBuilder()
    .SetSubject(b => b.SetCommonName("Example persisted certificate"))
    .SetKeyStorageFlags(X509KeyStorageFlags.PersistKeySet | X509KeyStorageFlags.Exportable)
    .Create();
```

`CreateCertificateRequest()` returns the .NET `CertificateRequest` for a configured builder when you want to
sign it yourself. `AddExtensions` takes several extensions at once where `AddExtension` takes one, and each
replaces any extension already present under the same OID. `SetExtensions` replaces the whole collection.

### Build an OCSP responder, time-stamping or CRL signing certificate

```csharp
using var ocspResponder = new CertificateBuilder()
    .SetUsage(CertificateUsage.OcspSigning)
    .SetSubject(b => b.SetCommonName("Example OCSP responder"))
    .SetIssuer(issuer)
    .Create();

//RFC 3161 requires a TSA certificate's extended key usage to be critical, which the builder does
using var timeStampingAuthority = new CertificateBuilder()
    .SetUsage(CertificateUsage.TimeStamping)
    .SetSubject(b => b.SetCommonName("Example TSA"))
    .SetIssuer(issuer)
    .Create();

//RFC 5280 defines no extended key usage for CRL signing, so this profile emits none and asserts cRLSign
//alone. An indirect CRL issuer is conventionally issued under the authority's own name.
using var crlIssuer = new CertificateBuilder()
    .SetUsage(CertificateUsage.CrlSigning)
    .SetSubject(issuer.SubjectName)
    .SetIssuer(issuer)
    .Create();
```

### Build a key agreement (ECDH) certificate

An ECDH key derives a shared secret and cannot sign anything, so these certificates assert
`keyAgreement` rather than `digitalSignature` and must be issued by a CA. Self-signing, CSRs, and the
`CA`, `CodeSign`, `OcspSigning`, `TimeStamping` and `CrlSigning` usages are all rejected. Supplying a
`SignatureGenerator` does not lift those restrictions, since it signs with an unrelated key.

```csharp
using var ecdhCert = new CertificateBuilder()
    .SetUsage(CertificateUsage.SMime)
    .SetSubject(b => b.SetCommonName("user@fake.domain"))
    .SetKeyAlgorithm(KeyAlgorithm.ECDiffieHellman(ECCurve.NamedCurves.nistP384))
    .SetIssuer(issuer)
    .Create();

using var privateKey = ecdhCert.GetECDiffieHellmanPrivateKey();
```

An ECDH public key is indistinguishable from an ECDsa one inside a certificate: same algorithm OID,
same curve parameters. The builder therefore takes the distinction from `SetKeyAlgorithm`, or from the
runtime type of a key passed to `SetKeyPair`. If you use `SetPublicKey` for an ECDH key held elsewhere,
call `SetKeyAlgorithm(KeyAlgorithm.ECDiffieHellman())` first, or the key will be treated as ECDsa.

### Build a post-quantum certificate

> ⚠️ **Experimental.** The post-quantum surface is marked `[Experimental("FLUENTCERT001")]` and may
> change. Suppress it per call site with `#pragma warning disable FLUENTCERT001`, or project-wide
> with `<NoWarn>$(NoWarn);FLUENTCERT001</NoWarn>`. The .NET types underneath are themselves
> experimental under `SYSLIB5006`, so any code naming one already has to suppress that; this library
> adds its own ID rather than implying only Microsoft's half is unsettled.

Requires .NET 10 at runtime. ML-DSA (FIPS 204), SLH-DSA (FIPS 205), Composite ML-DSA and ML-KEM
(FIPS 203) each expose their parameter sets as `KeyAlgorithm` members.

```csharp
#pragma warning disable FLUENTCERT001

using var cert = new CertificateBuilder()
    .SetKeyAlgorithm(KeyAlgorithm.MLDsa65)
    .SetSubject(b => b.SetCommonName("Example ML-DSA certificate"))
    .Create();
```

Availability depends on the platform's cryptographic provider at runtime, so test for it rather than
inferring it from the operating system:

```csharp
if (KeyAlgorithm.SlhDsaSha2_128f.IsSupported) {
    //...
}
```

`IsSupported` reports whether a certificate can actually be built, not merely whether a key can be
generated. The two come apart in practice. As of .NET 10:

|Algorithm|Windows|Linux, OpenSSL 3.5+|Linux, OpenSSL 3.0|
|---|---|---|---|
|ML-DSA|✅|✅|❌|
|SLH-DSA|❌|✅|❌|
|ML-KEM|❌ *(key cannot be attached to a certificate)*|✅|❌|
|Composite ML-DSA|❌ *(no platform can sign a certificate with one)*|❌|❌|

On Linux what decides it is the OpenSSL version, not the distribution. OpenSSL 3.5+ supports these
algorithms and 3.0 supports none of them, so Ubuntu 26.04, Debian 13 and Alpine 3.22+ work while
Ubuntu 24.04 does not. Selecting an unsupported algorithm throws `PlatformNotSupportedException`
from `Create()` rather than producing a certificate that does not work.

The members exist on every target framework so the API surface does not vary; on .NET 8 and .NET 9
`Create()` throws.

ML-KEM is key encapsulation, not signing. Like `ECDiffieHellman`, an ML-KEM certificate must be
issued by a CA, cannot self-sign, cannot be a CA or a code-signing, OCSP-signing, time-stamping or CRL-signing
certificate, and has no CSR. It asserts `keyEncipherment`, not `keyAgreement`: encapsulating to the
certified key is key transport rather than Diffie-Hellman agreement.

### Supply, read and export a post-quantum key yourself

.NET's post-quantum key types (`MLDsa`, `SlhDsa`, `CompositeMLDsa` and `MLKem`) do not derive from
`AsymmetricAlgorithm`, so `SetKeyPair(AsymmetricAlgorithm)` cannot take them. `CertificateKey` wraps any key,
classical or post-quantum, and `SetKeyPair(CertificateKey)` takes it. It is the type `GetPrivateKey()` returns.

A `CertificateKey` owns the key it wraps and disposes it. A key you pass to `SetKeyPair` is still yours,
so the builder does not dispose it. See [Key ownership and disposal](#key-ownership-and-disposal).

```csharp
#pragma warning disable FLUENTCERT001, SYSLIB5006

//Supply a key you generated, such as one you keep for renewals
using var key = new CertificateKey(MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65));

using var cert = new CertificateBuilder()
    .SetSubject(b => b.SetCommonName("Example ML-DSA certificate"))
    .SetKeyPair(key)
    .Create();

//Read the private key back out of a certificate
using var extracted = cert.GetPrivateKey();
```

The key can be exported without reaching through to the .NET type underneath:

|Method|Returns|
|---|---|
|`ExportSubjectPublicKeyInfo()`|The public key as DER.|
|`ExportPkcs8PrivateKey()`|The private key as unencrypted DER.|
|`ExportPkcs8PrivateKeyPem()`|The private key as unencrypted PEM.|
|`ExportEncryptedPkcs8PrivateKeyPem(password, parameters)`|The private key as password-protected PEM.|

```csharp
var pem = key.ExportPkcs8PrivateKeyPem();

var protectedPem = key.ExportEncryptedPkcs8PrivateKeyPem(
    "hunter2",
    new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 100_000));
```

The `ToPrivateKeyPemString` and `ExportAsPrivateKeyPem` extension methods in
[AsymmetricAlgorithm extension methods](#asymmetricalgorithm-extension-methods) take an `AsymmetricAlgorithm`, so
they cannot export a post-quantum key. Use the methods above. `AsMLDsa`, `AsSlhDsa`, `AsMLKem`,
`AsCompositeMLDsa` and `AsAsymmetricAlgorithm` return the underlying key, or `null` when it is another kind.
Dispose the `CertificateKey` rather than anything reached through them. The `CertificateKey` members for
post-quantum types exist only when the library is built for .NET 10, and the export methods work on every
target framework for a classical key.

### Advanced: signing with a key held in an HSM, TPM or cloud KMS

When the private key can't leave the device, supply the public key to certify with `SetPublicKey` and
an `X509SignatureGenerator` to do the signing with `SetSignatureGenerator`. The builder never needs
the private key, and the certificate it returns has none attached.

```csharp
//Your implementation, calling out to the HSM/TPM/KMS to sign
var remoteSigner = new MyRemoteSignatureGenerator(keyId);

//Issuing from a CA whose key is remote: the issuer certificate needs no private key
using var issuedCert = new CertificateBuilder()
    .SetUsage(CertificateUsage.Server)
    .SetSubject(b => b.SetCommonName("*.fake.domain"))
    .SetIssuer(caCertWithoutPrivateKey)
    .SetSignatureGenerator(remoteSigner)
    .Create();

//Self-signing a root whose key is remote: supply both halves of that key
using var rootCert = new CertificateBuilder()
    .SetUsage(CertificateUsage.CA)
    .SetSubject(b => b.SetCommonName("Example HSM-backed root CA"))
    .SetPublicKey(remotePublicKey)
    .SetSignatureGenerator(remoteSigner)
    .Create();
```

Nothing checks that the generator matches the public key you supplied; that pairing is yours to get
right. What is checked is that you supply both when self-signing, since either one alone produces a
certificate that cannot verify.

### Advanced: certificate with customized extensions

```csharp
using var customCert = new CertificateBuilder()
    .SetFriendlyName("Example certificate with customized extensions")
    .SetSubject(b => b.SetCommonName("Example certificate with customized extensions"))
    .AddExtension(new X509BasicConstraintsExtension(false, false, 0, true))
    .AddExtension(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment | X509KeyUsageFlags.DataEncipherment, true))
    .AddExtension(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid(Oids.AnyExtendedKeyUsage) }, false))
    .SetIssuer(issuer)
    .Create();
```

### Advanced: certificates with name constraints, revocation and policy information

```csharp
//Permit the CA cert to issue certificates for specific names and IP addresses
var permittedNames = new GeneralNameListBuilder()
    .AddDnsName(".mydomain.local")
    .AddEmailAddress("mydomain.local")
    .AddIPAddress(ipAddress: "192.168.0.0", subnetMask: "255.255.255.0")
    .Create();

using var issuer = new CertificateBuilder()
    .SetFriendlyName("Example constrained root CA")
    .SetUsage(CertificateUsage.CA)
    .SetSubject(b => b.SetCommonName("Example constrained root CA"))
    .SetNotAfter(DateTimeOffset.UtcNow.AddMonths(1))
    .SetPathLength(1)
    .AddExtension(new X509NameConstraintExtension(permittedNames, null))
    .Create();

using var webCert = new CertificateBuilder()
    .SetFriendlyName("Example certificate with revocation and policy information")
    .SetUsage(CertificateUsage.Server)
    .SetIssuer(issuer)
    .SetSubject(b => b.SetCommonName("*.mydomain.local"))
    .SetSubjectAlternativeNames(x => x.AddDnsName("*.mydomain.local"))
    //Where to check this certificate's revocation status, and where to fetch the issuer
    .SetAuthorityInformationAccess(
        ocspUri: "http://ocsp.mydomain.local/",
        caIssuersUri: "http://pki.mydomain.local/issuer.cer")
    //Where the issuer publishes its revocation lists
    .SetCrlDistributionPoints("http://crl.mydomain.local/root.crl")
    //The policies this certificate is issued under
    .SetCertificatePolicies(new Oid(Oids.DomainValidatedCertPolicy))
    .Create();
```

`SetAuthorityInformationAccess` also takes collections, for more than one OCSP responder or CA Issuers
location. `SetCertificatePolicies` takes `Oid`s, either as `params` or a collection; a raw OID string is
also accepted, as a single value or a collection, for callers who would rather not construct an `Oid`.
`Oids` has the CA/Browser Forum's other baseline-requirements and EV policy identifiers:
`OrganizationValidatedCertPolicy`, `IndividualValidatedCertPolicy`, `ExtendedValidationCertPolicy`,
`ExtendedValidationCodeSigningCertPolicy` and `CodeSigningRequirementsCertPolicy`. Each of the three
helpers replaces any earlier value rather than adding a second extension under the same OID.

All three extensions are non-critical by default, but the specifications back that differently for each.
Authority Information Access has no `critical` option at all: RFC 5280 s4.2.2.1 says it MUST be
non-critical. CRL Distribution Points only SHOULD be non-critical under RFC 5280 s4.2.1.13; the CA/Browser
Forum Baseline Requirements certificate profiles (s7.1.2) go further and require it. Certificate Policies
criticality is neither required nor recommended either way by RFC 5280, which only says what a validator
must do when the extension is critical, but the same Baseline Requirements profiles require it non-critical
too. `SetCrlDistributionPoints` and `SetCertificatePolicies` both accept `critical: true` for a profile that
needs otherwise, alongside a collection rather than `params`.

### Criticality conformance

RFC 5280 states hard criticality rules for several extensions, and each is about the flag beside the
extension rather than the value inside it. So an extension breaking one is written with the flag the RFC
requires, and its value goes out exactly as supplied:

|Extension|Required|Rule|
|---|---|---|
|Authority Key Identifier|non-critical|s4.2.1.1|
|Subject Key Identifier|non-critical|s4.2.1.2|
|Subject Directory Attributes|non-critical|s4.2.1.8|
|Freshest CRL|non-critical|s4.2.1.15|
|Authority Information Access|non-critical|s4.2.2.1|
|Subject Information Access|non-critical|s4.2.2.2|
|Name Constraints|critical|s4.2.1.10|
|Policy Constraints|critical|s4.2.1.11|
|Inhibit anyPolicy|critical|s4.2.1.14|
|Basic Constraints, `cA=TRUE` with `keyCertSign`|critical|s4.2.1.9|
|Subject Alternative Name, empty subject|critical|s4.2.1.6|

This matters most for `UseCertificateSigningRequest`, where the extension came from the requester rather
than from you. An `accept` predicate that whitelists by OID alone would otherwise issue whatever
criticality was asked for:

```csharp
using var issued = new CertificateBuilder()
    .SetIssuer(ca)
    //The request asks for a critical Authority Information Access, which RFC 5280 s4.2.2.1 forbids
    .UseCertificateSigningRequest(csr, ext => ext.Oid?.Value == Oids.AuthorityInformationAccess)
    .Create();

//...but it is issued non-critical, with the OCSP and CA Issuers URIs the request named
Console.WriteLine(issued.Extensions
    .First(x => x.Oid?.Value == Oids.AuthorityInformationAccess)
    .Critical); //False
```

Every rule above keys off the extension's OID alone, except the last two. Basic Constraints is corrected
only when its value decodes and says `cA=TRUE` *and* the certificate's key may validate signatures on
certificates, since s4.2.1.9 attaches its requirement to that condition and leaves the choice open
otherwise: a CA certificate whose key signs only revocation lists keeps whatever flag you gave it. A key
usage extension that reads back and omits `keyCertSign` is the only thing that settles this, so a
certificate with no key usage at all, or one this library cannot read, is treated as able to sign
certificates. A Basic Constraints value that will not decode goes out with the flag as supplied. Subject
Alternative Name is corrected only when the subject name is empty.

### What this library is responsible for

FluentCertificates builds the certificate you describe. It is not a certificate authority, and it does
not own your issuance policy.

Everything it consumes is yours except a signing request. When you configure a builder you are the
trust authority for what you are making, and you could produce the same certificate from
`CertificateRequest` directly. A signing request is the one input that comes from somebody else, and it
contributes a subject name, a public key, and whichever extensions you explicitly accepted.

So the library takes responsibility for encoding faithfully what you asked for, for correcting
criticality where RFC 5280 requires it, for never letting a request quietly replace something you set
yourself, and for refusing a certificate that contradicts the `Usage` you stated.

It does not decide whether you *should* issue. Whether a requester is entitled to a name, which
extensions your policy permits, what values those may carry, and what your CA may certify are all
yours. A certificate this library agrees to build is not thereby safe to trust, because no such
property exists independently of the policy you issue under.

### What the builder refuses

Criticality is a flag beside an extension, so a violation can be corrected. Other things cannot be corrected
without deciding what the caller meant, and those are refused. They all throw an
`InvalidOperationException`. The list
is short, and follows the boundary above: a value contradicting the `Usage` you stated about whether this is
a certificate authority, a signing request signed by a key other than the one it certifies, and the narrow
case of a value this builder cannot read, since it can neither correct nor vouch for that. Everything else is
your policy to set:

- **Basic Constraints disagreeing with the profile about whether this is a certificate authority.** A
  requester slipping `cA=TRUE` past a permissive `accept` predicate on an end-entity profile walks away able
  to issue certificates for anyone, and correcting the criticality does not stop that: a validator honours
  `cA=TRUE` whichever way the flag is set. The mirror case, `cA=FALSE` on `CertificateUsage.CA`, strips the
  authority you asked for.
- **Key Usage asserting `keyCertSign` under an end-entity profile,** or not asserting it under
  `CertificateUsage.CA`. `keyCertSign` is what makes a certificate able to mint others. `cRLSign` is left
  alone, since an indirect CRL issuer is conventionally an end-entity certificate asserting exactly that;
  `CertificateUsage.CrlSigning` is the profile for one.
- **A `Usage` profile whose certificate exists to sign, on a key that cannot sign.** `CertificateUsage.CA`,
  `CodeSign`, `OcspSigning`, `TimeStamping` and `CrlSigning` all assert a key usage describing an operation
  an ML-KEM or ECDH key can never perform, and RFC 9935 s5 permits an ML-KEM certificate no key usage but
  `keyEncipherment`. Substituting that bit instead would hand you a certificate you did not ask for, so this
  refuses. It is checked on the request path as well as on `Validate`, since `CreateCertificateRequest`
  hands back something you can sign yourself.
- **Either of those two extensions carrying a value this builder cannot read.** The value has to decode, and
  it has to be a single encoded value with nothing after it. Bytes past the end are what one reader skips
  and another reads: an empty `SEQUENCE` followed by a stray `cA=TRUE` reads here as `cA=FALSE`, agreeing
  with an end-entity profile, while OpenSSL and Windows CryptoAPI read the well-formed part and honour the
  authority. Issuing such a value would let a requester assert to a validator the very thing the check above
  failed to see. How the value is spelled is not asked about: a `cA` written out as `FALSE` rather than
  omitted at its DEFAULT is not canonical DER, but real certificates carry it and every reader takes it for
  `FALSE`. What counts as readable is the framework's answer, not this library's, and on .NET 8 and 9 basic
  constraints are decoded through the platform: a `pathLenConstraint` larger than an `Int32` conforms to
  RFC 5280, and those two frameworks refuse it on Windows while reading it as `0` on Linux. Only `cA` is
  consulted and the value is written out as you supplied it, so nothing here turns on the path length.
- **A signing request whose `SignatureGenerator` holds a key other than the one it certifies.** A PKCS#10
  request is signed to prove the requester holds the private key for the public key being certified, so
  `CreateCertificateSigningRequest` refuses one signed by any other key: such a signature proves nothing. A
  generator over the key it certifies, which is how an unexportable key signs its own request, is fine. This
  is the one place a mismatched signing key is refused. On the certificate path it is not, because there
  every key is yours to choose and the hazard is one of naming, described below.
- **An Authority Key Identifier naming a key other than the `Issuer`'s,** or carrying no readable key
  identifier at all. This one turns on `Issuer` rather than `Usage`: RFC 5280 s4.2.1.2 makes the issuer's
  subject key identifier the value that MUST appear there, so naming an issuer settles what belongs in it
  and anything else contradicts the certificate's own account of who signed it. Detailed below.
- **A certificate with an empty subject and no Subject Alternative Name.** RFC 5280 s4.2.1.6 requires that
  extension of a certificate whose subject is empty, because it is then the only name the certificate has,
  and one without either identifies nobody at all. This is the only refusal on the list settled from the
  builder's own configuration rather than from an extension's value, so it comes from `Validate` alongside
  the other configuration checks. A signing request is exempt:
  `CreateCertificateSigningRequest` does not call `Validate`, and leaving your name to the authority is a
  normal thing to ask of one.
- **A Subject Alternative Name extension carrying no entries, or one this builder cannot read.** RFC 5280
  s4.2.1.6 requires at least one entry when the extension is present; an empty one identifies nobody, and
  the criticality rule above would still mark it critical over an empty subject, asserting to every
  validator that a value carrying no names must be understood and honoured. Unlike the empty-subject
  refusal, this one has nothing to do with the subject, so it applies to a signing request too. Bytes past
  the SAN's own encoded value are refused the same way an unreadable basic constraints or key usage value
  is: read the extent, not the spelling.

> **Set a `Usage` before accepting anything from a request.** A builder with no `Usage` has declared no
> intent to measure an extension against, so the refusals made against a `Usage` are skipped: the basic
> constraints, key usage and key-cannot-sign ones. The rest still apply. A request accepted onto such a builder can carry `cA=TRUE` and `keyCertSign`, and the certificate
> issued from it will sign other certificates that chain to your issuer.

Almost nothing else in a request is screened. What an extension says is the `accept` predicate's decision,
and every other field crosses over as the requester wrote it, **the subject name included**. Nothing here
asks whether a requester is entitled to the name it wants, so call `SetSubject` afterwards if your CA issues
only under names it has verified. RFC 5280 s6.3.3 accepts a revocation list from any certificate whose
subject matches the target's issuer and whose key usage asserts `cRLSign`, without requiring `cA=TRUE`, so a
leaf you issue under your own CA's name can revoke everything that CA ever issued; both OpenSSL and Java
PKIX honour that. Comparing a requested name against your own is a judgement about how a relying party will
read it, which depends on the validator and the Unicode tables it carries, so it stays with you.

The key behind the name is yours to choose in the same way. Build a certificate under a real CA's name but
signed with an unrelated key, whether by leaving `Issuer` unset so it is self-issued or by naming that CA as
`Issuer` while signing with something else, and a validator doing that name match may read it as the CA's own
successor and build a path for it, `cA=FALSE` notwithstanding: Java's `CertPathBuilder` will select such a
certificate as a CRL issuer and report a third party revoked. RFC 5280 defines exactly this shape, a
self-issued certificate that is not self-signed, and uses it for CA key rollover, so the builder cannot tell
the abuse from the legitimate use and encodes what you asked for. Every key in that certificate is one you
supplied, so whether to build it is your call, not the library's. The distinct case where the request itself
is signed by the wrong key, which no rollover explains, is the proof-of-possession refusal above.

The one exception is an Authority Key Identifier. It names whoever signs the certificate, which the requester
cannot know beforehand, and unlike everything else here there is exactly one right answer that the builder
already knows. RFC 5280 s4.2.1.2 states it as a MUST: the issuer's subject key identifier is the value that
belongs in the key identifier field of the certificates it issues. So an Authority Key Identifier that names
some other key is refused at issuance, whether it arrived through `AddExtension`, a `Set*` helper or an
accepted request, and regardless of whether `SetIssuer` was called before or after it. This is the same shape
as the `Usage` refusals: setting an issuer declares who signs, and an identifier naming a different key
contradicts it.

Only the key identifier field is compared, so an extension also carrying `authorityCertIssuer` and
`authorityCertSerialNumber`, which s4.2.1.1 permits alongside it, is not refused for carrying them. An
extension with no readable key identifier at all is refused too, because s4.2.1.1 requires that field in
every certificate a conforming CA generates, and a supplied one displaces the extension the builder would
have written, leaving the certificate naming no signing key. The check needs an issuer to compare against,
so it is skipped where none is set: to build a certificate whose Authority Key Identifier deliberately names
something else, leave `Issuer` unset and sign it with `SetSignatureGenerator`, or use `CertificateRequest`
directly.

Where an issuer publishes no subject key identifier of its own, the value is derived from its public key
rather than substituted with its name and serial number, both for the extension the builder writes and for
the one it compares a request against. That follows s4.2.1.1's own advice that the key identifier "SHOULD be
derived from the public key used to verify the certificate's signature".

A requested Subject Key Identifier is *not* checked, which is worth saying because the symmetry invites the
assumption that it is. It labels the requester's own key, so the requester knows the right answer. RFC 5280
s4.2.1.2 only recommends deriving that label from the key: it describes two common derivations, the full
SHA-1 hash and a truncated 8-byte form, and then allows that other methods of generating unique numbers are
acceptable too. A label need not be a function of the key at all, so no comparison distinguishes a
conforming one from a careless one, and refusing on a mismatch would assert a rule that section does not
state. Which labels you honour is your policy, applied through the `accept` predicate.

`Extensions` on the builder keeps reporting whatever it was handed.

---

## Certificate revocation lists

`X509CrlBuilder` encodes and signs a CRL. It does not keep the list of revoked certificates, number CRLs
across publications, schedule them or publish them: those stay with the caller, who passes in the entries
and the number each time.

```csharp
var crl = new X509CrlBuilder()
    .SetIssuer(ca)                                   // needs a private key, and cRLSign if it states a key usage
    .SetCrlNumber(42)                                // must rise with every CRL the issuer publishes
    .SetNextUpdate(DateTimeOffset.UtcNow.AddDays(7))
    .AddRevokedCertificate(RevokedCertificate.From(leaf, DateTimeOffset.UtcNow, X509RevocationReason.KeyCompromise))
    .Create();

File.WriteAllText("ca.crl.pem", crl.ToPemString());
```

An issuer made with `CertificateUsage.CrlSigning` works, which .NET's own `CertificateRevocationListBuilder`
refuses because that certificate is not a CA.

### Partitioned, delta and indirect CRLs

A `CrlDistributionPoint` states where a CRL is published and which certificates it covers. Pass the same
value to the certificates and to the CRL so the two agree:

```csharp
var endEntities = new CrlDistributionPoint("http://crl.example.test/ee.crl") {
    Covers = CrlCoverage.EndEntityCertificates,
    DeltaUris = ["http://crl.example.test/ee-delta.crl"]
};

var leaf = new CertificateBuilder().SetIssuer(ca).SetSubject("CN=leaf").SetCrlDistributionPoints(endEntities).Create();

var full = new X509CrlBuilder().SetIssuer(ca).SetCrlNumber(10).SetNextUpdate(next)
    .SetDistributionPoint(endEntities).AddRevokedCertificates(allRevokedSoFar).Create();

// Everything revoked since `full`, numbered above it, with the same scope
var delta = new X509CrlBuilder().SetIssuer(ca).SetCrlNumber(11).SetNextUpdate(next)
    .SetDistributionPoint(endEntities).SetDeltaOf(full).AddRevokedCertificates(revokedSinceFull).Create();
```

A scope is always written, even for `CrlCoverage.AllCertificates`, because a CRL that states none claims to
be the complete list and a relying party would read a shard's silence as "not revoked". A `CrlIssuer` on the
distribution point makes the CRL indirect, listing certificates issued by other authorities; each
`RevokedCertificate` then names its `CertificateIssuer`.

Client support is uneven. Windows and .NET on Linux honour a scope and treat a CRL that does not match as
unusable. Windows uses delta CRLs; .NET on Linux never fetches them. Neither honours indirect CRLs. Browsers
do not read CRLs named in certificates. Reason partitioning is not supported.

`CertificateRevocationList.Load` and `LoadPem` read any CRL, not only ones built here:

```csharp
var crl = CertificateRevocationList.LoadPem(File.ReadAllText("ca.crl.pem"));
bool genuine = crl.VerifySignature(ca);
foreach (var revoked in crl.RevokedCertificates) { /* serial, date, reason, invalidity date */ }
```

## Key ownership and disposal

`X509Certificate2`, every `AsymmetricAlgorithm` and every `CertificateKey` are disposable. Three
rules cover who releases what:

* Keys the builder generates are disposed by the builder, as soon as `Create()` no longer needs
  them. You never see them.
* Keys you supply, through `SetKeyPair` or `SetPublicKey`, are yours. The builder never disposes
  them, so the same key can be reused across as many certificates as you like.
* Keys you extract from a certificate, through `GetPrivateKey()` or .NET's own
  `GetRSAPrivateKey()` and friends, are yours to dispose. Each call hands back a *new* instance, so
  calling it in a loop without a `using` leaks one handle per iteration.

Disposing an extracted key doesn't affect the certificate it came from, or any other instance
obtained from it, so the certificate stays usable and can be asked for its key again.

```csharp
//The certificate and the extracted key are separate disposables
using var cert = new CertificateBuilder().SetSubject(b => b.SetCommonName("Example")).Create();
using var key = cert.GetPrivateKey();
```

Certificates the library returns to you are always yours. Nothing in `CertificateFinder` or the export
path disposes a certificate you can still reach.

`CertificateFinder` does dispose certificates you can't reach: ones it loaded from a store or a file and
then discarded, because a `Where` rejected them or because a terminal counted them without handing them
back. You
never see those, and nothing else could release them. Certificates you supplied yourself, through
`AddCertificates` or a custom source that overrides `Release` to a no-op, are left alone either way.

Two exceptions, both producing a sequence that mixes objects you own with objects the call created, with
no way to tell them apart, so don't dispose their elements:

- `FilterPrivateKeys`: when it strips a private key it returns a keyless copy, and otherwise passes your
  original through.
- `X509ChainBuilder.Export()`: it hands back your own instances wherever you supplied them, and a keyless
  copy only for a chain element the platform supplied itself. See
  [Building a Certificate Chain](#building-a-certificate-chain).

---

## Exporting certificates

Exporting requires the [FluentCertificates.Extensions](https://www.nuget.org/packages/FluentCertificates.Extensions) package (included in the top-level `FluentCertificates` package) and is found under the `FluentCertificates` namespace.

Everything goes through the `Export()` extension method, available on `X509Certificate2`, `X509Certificate2Collection`, `X509Chain` and `IEnumerable<X509Certificate2>`. It returns a `CertificateExportBuilder`: configure it with `With*`, choose a format with `As*`, then finish with `To*`.

**Private keys are opt-in.** An export carries certificates and nothing else until you ask for a key, so
`cert.Export().AsPkcs12().ToFile("cert.pfx")` writes a PFX with **no** private key in it. Add
`WithPrivateKey()` for the anchor's key (see below), or `WithAllPrivateKeys()` for every key you hold.

```csharp
//PEM, certificate only
cert.Export().AsPem().ToPemString();

//PEM including the private key
cert.Export().WithPrivateKey().AsPem().ToFile("cert.pem");

//Password-protected PKCS#12 (PFX), key included
cert.Export().WithPrivateKey().WithPassword("hunter2").AsPkcs12().ToFile("cert.pfx");

//Raw DER/CER bytes
cert.Export().AsCert().ToByteArray();

//A whole chain as PKCS#7, binary DER or base64 in a PKCS7 block
chain.Export().AsPkcs7().ToByteArray();
chain.Export().AsPkcs7Pem().ToFile("chain.p7b");
chain.Export().AsPkcs7Pem().ToPemString();

//A leaf plus its issuers, no private keys anywhere
leafCert.Export().AddChain([leafCert, intermediateCert, rootCert]).AsPkcs12().ToByteArray();
```

|Stage|Methods|
|-|-|
|Configure|`WithPrivateKey()`, `WithAllPrivateKeys()`, `WithoutPrivateKeys()`, `WithKeys(ExportKeys)`, `WithPassword(string?)`, `WithPassword(SecureString)`, `WithoutPassword()`|
|Add|`AddChain(X509Chain)`, `AddChain(...)`, `AddCertificates(...)`|
|Format|`AsPem()`, `AsPkcs12()`, `AsPkcs7()`, `AsPkcs7Pem()`, `AsCert()`|
|Finish|`ToPemString()` (`AsPem()` and `AsPkcs7Pem()` only), `ToByteArray()`, `ToFile(path)`, `ToStream(stream)`|

`With*` configures the export and replaces whatever was set before; `Add*` appends certificates to it.
Every `Add*` method deduplicates by thumbprint, so a certificate already present is skipped.

`WithPrivateKey()` (singular, the anchor's key) and `WithAllPrivateKeys()` (every key) do different
things, so they are named to be hard to confuse.

`AddChain` and `AddCertificates` take `params IEnumerable<X509Certificate2>`, so an array, a LINQ query,
an `X509Certificate2Collection`, or a handful of individual certificates all bind to the same method:

```csharp
leafCert.Export().AddChain(midCert, rootCert);              //loose arguments
leafCert.Export().AddChain(chainArray);                     //an array
leafCert.Export().AddCertificates(store.Certificates);      //an X509Certificate2Collection
leafCert.Export().AddCertificates(certs.Where(IsCurrent));  //a lazy sequence
```

Each `WithPassword` overload clears the other kind of password, so the last call wins, and
`WithoutPassword()` clears both. Only PEM and PKCS#12 use a password; `AsPkcs7()`, `AsPkcs7Pem()` and
`AsCert()` ignore any you set. A `SecureString` password is honoured by both of those, but only
`AsPem()` keeps it out of the managed heap: the platform's PKCS#12 export takes a `string`, so
`AsPkcs12()` has to materialise one.

**Ordering follows the API you used, not what the certificates look like.** A chain is sorted; a
collection is preserved:

```csharp
//A chain: AddChain declares it one, so it is sorted leaf-first however it arrives
leafCert.Export().AddChain([rootCert, midCert]).AsPem().ToPemString();
//  -> leaf, mid, root

//Several chains: each call sorted as a unit, blocks appended in call order
leaf1.Export().AddChain([mid1, root1]).AddChain([root2, mid2, leaf2]).AsPem().ToPemString();
//  -> leaf1, mid1, root1, leaf2, mid2, root2

//A collection: a bundle, written exactly as supplied even if it happens to form a chain
new[] { rootCert, midCert, leafCert }.Export().AsPem().ToPemString();
//  -> root, mid, leaf

//AddCertificates appends without claiming a relationship, so it never reorders either
leafCert.Export().AddChain([rootCert, midCert]).AddCertificates([otherRoot, unrelated]).AsPem().ToPemString();
//  -> leaf, mid, root, otherRoot, unrelated
```

`chain.Export()` needs no sorting, since `X509Chain.ChainElements` is already leaf-first. An `AddChain`
group that does not form a single chain is appended in the order given.

This matters most for PEM, where TLS servers require the sender's certificate first, but the order is
preserved in PKCS#12 and PKCS#7 too and reappears in PEM as soon as anyone runs
`openssl pkcs12 -in cert.pfx -nokeys`.

`ExportKeys.Primary` and `AsCert()` are the only parts that need a designated certificate, and they read
it from the builder's `Anchor` rather than from position. `cert.Export()` anchors on that certificate and
`chain.Export()` on the chain's end certificate, so adding issuers with `AddChain(...)` can never
retarget the export, even when the result does form a valid chain:

```csharp
//Exports the intermediate, because that is what the builder was anchored on
intermediateCert.Export().AddChain([rootCert, leafCert]).AsCert().ToByteArray();
```

`collection.Export()` and the `IEnumerable<X509Certificate2>` overload designate no leaf, so a bundle of
more than one certificate throws `InvalidOperationException` there, when the export is written with a `To*`
method rather than at `AsCert()`. This holds even when the certificates do form a chain: a bundle names
no primary certificate, and arriving first is not evidence of being one. A bundle holding exactly one
certificate does not throw, because that certificate becomes the primary. Since keys are opt-in, the
`ExportKeys.Primary` half of that only bites when you actually write `WithPrivateKey()` on a bundle.

```csharp
//Throws: a bundle, so nothing says which certificate to export
new[] { rootCert, midCert, leafCert }.Export().AsCert().ToByteArray();

//Fine: declaring a chain is what makes the leaf knowable
leafCert.Export().AddChain([rootCert, midCert]).AsCert().ToByteArray();
```


---

## CertificateFinder examples

`CertificateFinder` requires the [FluentCertificates.Finder](https://www.nuget.org/packages/FluentCertificates.Finder) package and is found under the `FluentCertificates` namespace.

`CertificateFinder` searches certificate stores, directories and certificates you already hold, and
returns the ones that match. Like the other builders it is immutable, so every `Add*` and `Where` call
returns a new finder and leaves the original alone.

### Choosing where to search

|Method|Searches|
|---|---|
|`AddCommonStores()`|`My`, `CA` and `Root` for `CurrentUser`, plus `My`, `CA`, `Root` and `WebHosting` for `LocalMachine`|
|`AddStore(...)`, `AddStores(...)`|An `X509Store`, or a store name and `StoreLocation`|
|`AddDirectory(dir, recurse)`, `AddDirectories(...)`|`.crt`, `.cer`, `.der`, `.pem`, `.ca-bundle`, `.pfx`, `.p12`, `.pkcs12`, `.p7b` and `.p7c` files|
|`AddCertificates(...)`|Certificates you already hold in memory|
|`AddSource(...)`, `AddSources(...)`|A source of your own, covered at the end of this section|

```csharp
var finder = new CertificateFinder()
    .AddCommonStores()
    .AddDirectory("/etc/ssl/certs", recurse: true)
    .AddCertificates(alreadyLoaded);
```

The same source added twice is searched once. Searching a directory's top level and searching its whole
tree are different searches, so adding both runs both.

A `searchPattern` narrows a directory by file name, and is the one filter that saves work: a file it
excludes is never opened or parsed. Everything else you can ask about a certificate needs the file read
first. The pattern narrows the supported extensions rather than widening them, so `*.txt` finds nothing.

```csharp
var finder = new CertificateFinder().AddDirectory("/etc/ssl/certs", searchPattern: "ca-*.pem");
```

Every extension above except `.pfx`, `.p12` and `.pkcs12` is read by what the file actually holds
rather than by what its name promised. PEM or DER, a single certificate or a PKCS#7 bundle: all four
combinations are read under any of those names, because all of them turn up under each in practice.
Private keys and anything else that is not certificate material are passed over.

The name still decides one thing. A file called `.pem` or `.ca-bundle` may legitimately hold no
certificates, so an empty one is not reported. Under the other extensions an empty result means the
file is not what it claims, and it reaches `OnLoadFailure`.

PKCS#12 is the exception to all of this, since it has no text form and needs its own loader.

Pass a `password` to read password-protected `.pfx`, `.p12` and `.pkcs12` files. One password covers
the directory, and a file it does not open is skipped like any other unreadable file.

```csharp
var finder = new CertificateFinder().AddDirectory("/opt/deploy/certs", password: pfxPassword);
```

A source that is not there contributes nothing rather than failing the search: a store that does not
exist, a directory that does not exist, a directory or subdirectory that cannot be read, and a file that
cannot be parsed are all skipped. To see what a directory search skipped, give the source a handler:

```csharp
var certs = new CertificateDirectorySource("/etc/ssl/certs", recurse: true) {
    OnLoadFailure = (path, ex) => logger.LogWarning(ex, "Skipped {Path}", path)
};

var finder = new CertificateFinder().AddSource(certs);
```

`RemoveSource(...)`, `RemoveSources(...)` and `ClearSources()` narrow a finder that is already
configured. Sources compare by value, so you remove one by describing it rather than by holding on to
the instance you added.

```csharp
var withoutDirectories = finder.RemoveSources(x => x.Kind == "Directory");
```

### Narrowing the search

`Where` hands your predicate to every source, so a source able to answer it natively can, and one that
cannot applies it itself. Both LINQ forms bind to it:

```csharp
finder.Where(x => x.Certificate.Subject.Contains("example.com"));
from x in finder where x.Certificate.HasPrivateKey select x.Certificate;
```

`Any`, `All`, `First`, `FirstOrDefault`, `Last`, `LastOrDefault`, `Single`, `SingleOrDefault` and `Count`
take a predicate the same way, and stop as soon as they can: `FirstOrDefault` reads no further than the
source holding the first match.

Two things filter after collation instead, which is still correct and only costs work:

- Any other LINQ operator, `Select`, `OrderBy` and `Take` included. Once you call one, a later `Where` is
  ordinary LINQ over the results already gathered.
- A predicate held in a `Func<>` variable rather than written inline, since only an inline lambda becomes
  an expression tree.

`Last` and `LastOrDefault` read sources newest-added first. Which certificate is last *within* a source
is unspecified, because neither a directory listing nor a store enumeration promises an order.

### Searching asynchronously

`AsAsyncEnumerable` returns the same results in the same order, reads files asynchronously, and takes a
`CancellationToken`, so a recursive scan over a large tree can be abandoned.

```csharp
await foreach (var result in finder.AsAsyncEnumerable(cancellationToken)) {
    Console.WriteLine(result.Certificate.Subject);
}
```

Every predicate-taking method above has an `Async` counterpart: `AnyAsync`, `AllAsync`, `FirstAsync`,
`FirstOrDefaultAsync`, `LastAsync`, `LastOrDefaultAsync`, `SingleAsync`, `SingleOrDefaultAsync` and
`CountAsync`, each taking an optional `CancellationToken`.

```csharp
var count = await finder.CountAsync(x => x.Certificate.HasPrivateKey, cancellationToken);
```

Prefer these to async LINQ over `AsAsyncEnumerable`. A terminal that matches certificates without
returning them has to dispose them, and only these do.

The finder is not itself an `IAsyncEnumerable<T>`, which is why `AsAsyncEnumerable` is a method. A type
implementing both sequence interfaces makes every LINQ operator ambiguous on .NET 10, where
`System.Linq.AsyncEnumerable` is part of the framework, so `finder.Select(...)` and
`from x in finder select x` would stop compiling. EF Core's `DbSet<T>` dropped `IAsyncEnumerable<T>` in
version 6 over the same ambiguity and offers `AsAsyncEnumerable` in its place.

### Reading a result

Each result carries the `Certificate`, the `Source` that produced it, and a `Location` naming it within
that source: a full file path, or a store's location and name.

Results are never deduplicated, because where a certificate was found is part of the answer. The same
certificate in `CurrentUser\My` and `LocalMachine\My` is two results, and a file two overlapping
directory sources both reach is reported by each. To collapse them:

```csharp
finder.DistinctBy(r => (r.Certificate.Thumbprint, r.Source.Kind, r.Location));
```

Certificates the finder hands you are yours to dispose. Ones it loaded and then discarded it disposes
itself, and ones you supplied through `AddCertificates` it never touches. See
[Key ownership and disposal](#key-ownership-and-disposal).

### Find a specific certificate by thumbprint

```csharp
const string thumbprint = "622A2B8374D9BBE3969B91EDBC8F5152783AFC78";

var result = new CertificateFinder()
    .AddCommonStores()
    .FirstOrDefault(x => x.Certificate.Thumbprint.Equals(thumbprint, StringComparison.OrdinalIgnoreCase));
```

The `result.Certificate` from a store or directory source is a new instance that you dispose, while one from
`AddCertificates` is your own instance and stays yours. See
[Key ownership and disposal](#key-ownership-and-disposal).

### Find a valid certificate with matching subject, giving preference to included private keys

Both predicates go to the sources. The ordering runs afterwards, over the results that matched.

```csharp
var subject = new X500NameBuilder()
    .SetOrganization("My Org")
    .SetCountry("AU")
    .SetCommonName("fake.domain");

var cert = new CertificateFinder()
    .AddCommonStores()
    .Where(x => x.Certificate.IsValidNow())
    .Where(x => subject.EquivalentTo(x.Certificate.SubjectName, X500NameComparer.ValuesAnyOrder))
    .OrderBy(x => !x.Certificate.HasPrivateKey) //Ensure certs with private keys are listed before those without
    .Select(x => x.Certificate)
    .FirstOrDefault();
```

### Find certificates by subject or issuer name

`WhereSubjectMatches` and `WhereIssuerMatches` narrow the search by name, using one of the
`X500NameComparer` members or any other `IEqualityComparer<X500DistinguishedName>`. See [Comparing names](#comparing-names) for the built-in
comparers and what each of them disregards.

```csharp
var issued = new CertificateFinder()
    .AddCommonStores()
    .WhereIssuerMatches(ca.SubjectName)
    .ToList();

//Loosen it to match names that differ only in case, spacing or Unicode spelling
var alsoMisspelled = new CertificateFinder()
    .AddCommonStores()
    .WhereIssuerMatches(ca.SubjectName, X500NameComparer.Folded)
    .ToList();
```

Both default to `X500NameComparer.Values`, which disregards how the characters were encoded but nothing
else, and answers the same on every runtime.

### Find a certificate whose private key can actually sign

`HasPrivateKey` only reports that the certificate carries metadata naming a key. Picking an issuer on
that basis can select one whose key container was deleted, whose key ACL excludes you, or whose token
is absent, and the failure then surfaces much later as `CryptographicException: Keyset does not exist`
from somewhere unrelated. `CanSign()` resolves the key instead, so the dud is rejected at selection
time:

```csharp
var ca = new CertificateFinder()
    .AddCommonStores()
    .Where(x => subject.EquivalentTo(x.Certificate.SubjectName, X500NameComparer.ValuesAnyOrder))
    .Select(x => x.Certificate)
    .FirstOrDefault(x => x.CanSign());
```

It reaches the key store, so it costs far more than the property read it replaces. Narrow by subject or
thumbprint first and apply it last, as above.

### Advanced: write your own source

Derive from `AbstractCertificateSource` and hand it to `AddSource`. Two members are required: `Kind`,
a label for your source type, and `Enumerate`, which produces the candidates as `CertificateBatch`es. A
batch is one group of certificates your source loads at once, such as a file, paired with the `Location`
identifying where they came from.

```csharp
public sealed record EnvironmentCertificateSource(string Prefix) : AbstractCertificateSource
{
    public override string Kind => "Environment";

    protected override IEnumerable<CertificateBatch> Enumerate(CertificateFilter filter)
        => Variables().Select(name => new CertificateBatch(Load(name), name));

    private IEnumerable<string> Variables()
        => Environment.GetEnvironmentVariables()
            .Keys.Cast<string>()
            .Where(name => name.StartsWith(Prefix, StringComparison.Ordinal))
            .Order();

    private IEnumerable<X509Certificate2> Load(string name)
    {
        var pem = new X509Certificate2Collection();
        pem.ImportFromPem(Environment.GetEnvironmentVariable(name) ?? "");
        return pem;
    }
}

var result = new CertificateFinder()
    .AddSource(new EnvironmentCertificateSource("TLS_CERT_"))
    .FirstOrDefault(x => x.Certificate.IsValidNow());
```

`Enumerate` receives the `CertificateFilter` the caller built with `Where`. Apply as much of it as your
source can answer cheaply and ignore the rest: **returning more than matches is always correct, and
returning less never is.** The finder applies the filter in full afterwards, so a source that pushes
nothing down still gives the right answer and only costs speed. To translate a predicate into a native
query, read `filter.Predicates`, each of which carries the expression tree and a delegate compiled once.

Yielding a batch hands its certificates to the finder. The ones that match reach the caller, and every
other one is passed to `Release`, including the ones behind a caller who stopped reading at the first
match. Batches are pulled one at a time, so a source that yields a batch per file only ever loads as far
as the caller reads. Keep nothing of your own between batches and your source cannot leak.

The members you can override:

|Member|Why|
|---|---|
|`Release(CertificateFinderResult)`|What happens to a certificate the caller never receives. Disposes it by default, which is right for a source that loads certificates. Override it to a no-op for a source passing through certificates someone else owns.|
|`EnumerateDescending(CertificateFilter)`|Produces the same batches in reverse order. Each batch is read back to front for you, so reverse the order they come in and nothing else. Return `null`, the default, if your source cannot go backwards. Implementing it lets `Last` and `LastOrDefault` stop at the first match from the end instead of reading everything.|
|`EnumerateAsync(CertificateFilter, CancellationToken)`|Only worth overriding if your source has real asynchronous work, such as reading files or calling a service. By default it wraps `Enumerate`, so a source implementing the synchronous members alone is already usable from `AsAsyncEnumerable` and already cancellable. `EnumerateDescendingAsync` pairs with it the same way.|
|`Kind`|Required, but free-form. Callers group and deduplicate results on it.|

`AbstractCertificateSource` is an `abstract record`, so your source is a record too. Records compare by
value, and the finder deduplicates sources on that, so two sources describing the same thing are
searched once.

---

## X500NameBuilder examples

`X500NameBuilder` requires the [FluentCertificates.Builder](https://www.nuget.org/packages/FluentCertificates.Builder) package and is found under the `FluentCertificates` namespace.

`X500NameBuilder` builds the distinguished names used for a certificate's subject and issuer. Like
the other builders it is immutable: every method returns a new instance, so a builder can be shared
and used as a template safely.

### Building a subject name

```csharp
var subject = new X500NameBuilder()
    .SetCommonName("*.fake.domain")
    .SetOrganization("Example Pty Ltd")
    .SetOrganizationalUnits("Engineering", "Platform")
    .SetCountry("AU")
    .SetState("Victoria")
    .SetLocality("Melbourne");

//Renders as a display string in the RFC 4514 style, most specific first, with no spaces
Console.WriteLine(subject.ToString());

//Converts to X500DistinguishedName explicitly or implicitly
var dn = subject.Create();
X500DistinguishedName implicitly = subject;
```

`CertificateBuilder.SetSubject` takes a delegate, so the same methods are usually
used inline:

```csharp
using var cert = new CertificateBuilder()
    .SetSubject(b => b.SetCommonName("*.fake.domain").SetOrganization("Example Pty Ltd"))
    .Create();
```

### Reading values back

Every named setter, such as `SetCommonName`, has a matching `Get*`. Single-valued attributes return `null` when absent, and
multi-valued ones return an empty sequence.

```csharp
string? cn = subject.GetCommonName();                       //"*.fake.domain"
string? org = subject.GetOrganization();                    //"Example Pty Ltd"
IEnumerable<string> ous = subject.GetOrganizationalUnits();  //"Engineering", "Platform"
string? missing = new X500NameBuilder().GetCommonName();     //null
```

### Starting from an existing name

```csharp
var fromString = new X500NameBuilder("CN=example.com,O=Example Pty Ltd");
var fromDn = new X500NameBuilder(cert.SubjectName);

//Builders are immutable, so this leaves fromString untouched
var renamed = fromString.SetCommonName("other.example.com");
```

A string is read as strict [RFC 4514](https://www.rfc-editor.org/rfc/rfc4514), the same way on every
platform: no spaces around the separators, no quoted values and no `;` separator. Only the keywords
`CN`, `L`, `ST`, `O`, `OU`, `C`, `STREET`, `DC` and `UID` are recognised, so write any other attribute
type as an OID. A string that does not conform throws `FormatException`. Values are encoded as
`UTF8String`, except the attributes whose standard fixes another type: a country, serial number, DN qualifier, telephone number and destination indicator are `PrintableString`s, an X.121 address and international ISDN number are `NumericString`s, and a domain component and email address are `IA5String`s. A value written as `#` and hex digits is
a BER encoding, which is rewritten as DER and kept as raw bytes, or read as a string when it is one.

### Multi-valued relative names

A `+` joins the attributes of one relative distinguished name, as in `CN=Example+OU=Sales,O=Acme`.
Build one from a string, or with `AddRelativeDistinguishedName`:

```csharp
var name = new X500NameBuilder()
    .AddRelativeDistinguishedName(
        new X500Attribute(Oids.CommonNameOid, UniversalTagNumber.UTF8String, "Example"),
        new X500Attribute(Oids.OrganizationalUnitOid, UniversalTagNumber.UTF8String, "Sales"))
    .SetOrganization("Acme");
```

### Attributes without a dedicated method

Use `Add` or `Set` with an OID, optionally choosing the ASN.1 string encoding. `Add` appends another
RDN with the same OID; `Set` replaces any existing ones.

```csharp
var custom = new X500NameBuilder()
    .SetCommonName("example.com")
    .Add("0.9.2342.19200300.100.1.25", UniversalTagNumber.IA5String, "example", "com")
    .Remove(Oids.EmailAddressOid);
```

### Comparing names

`X500NameComparer` answers "are these the same name?", and is an
`IEqualityComparer<X500DistinguishedName>`, so it can key a dictionary or be handed to any API that
takes one. Five members, loosest last:

|Comparer|Disregards|
|---|---|
|`Exact`|Nothing. Compares the encoded bytes.|
|`Values`|How the characters were encoded.|
|`ValuesAnyOrder`|That, plus the order of the relative distinguished names.|
|`Folded`|Encoding, letter case, whitespace runs and Unicode spelling.|
|`FoldedAnyOrder`|That, plus the order of the relative distinguished names.|

```csharp
var bySubject = new Dictionary<X500DistinguishedName, X509Certificate2>(X500NameComparer.Values);
bySubject[cert.SubjectName] = cert;

X500NameComparer.Values.Equals(cert.IssuerName, ca.SubjectName);   //name chaining
```

`Values` is the usual choice. It finds names that differ only in ASN.1 string type, which is a real
difference rather than a hypothetical one: RFC 5280 s4.1.2.4 lets a conforming CA use either
`PrintableString` or `UTF8String`, and the RFC's own notes cite comparing the bytes across such a
transition as a cause of name chaining failures. It is also the only decoding member that answers the
same on every runtime.

`Folded` approximates how RFC 5280 s7.1 asks a relying party to compare names, and errs deliberately
towards matching. That bias is safe when looking something up and risky when deciding whether to trust
something. It also depends on the runtime's globalization support: under
`DOTNET_SYSTEM_GLOBALIZATION_INVARIANT` it silently stops folding and matches fewer names, so check
`X500NameComparer.CanFold` before relying on it.

The `AnyOrder` members depart from RFC 5280 s7.1, which matches two names only when the matching parts
appear in the same sequence. Prefer the ordered members wherever the answer decides whether something is
trusted.

#### From an X500NameBuilder

`EquivalentTo` takes any of them, defaulting to `Values`, so the order of the relative distinguished names
counts:

```csharp
var a = new X500NameBuilder().SetCommonName("example.com").SetCountry("AU");
var b = new X500NameBuilder().SetCountry("AU").SetCommonName("example.com");

a.EquivalentTo(b);                                      //false: order differs
a.EquivalentTo(b, X500NameComparer.ValuesAnyOrder);     //true: same attributes, different order
a.EquivalentTo("CN=example.com,C=AU");                  //true
```

The order is the one you gave. `Set` replaces an attribute where it stands, so setting a value again does
not reorder the name; a value that was not there yet is added at the end.

`Equals` is a different question: it compares the **encoded bytes**, as `X500NameComparer.Exact` does.
Two names that render as the same string can still differ, because the ASN.1 string type is part of the
encoding. The setters and the string parser choose a string type the same way, so they agree. A string
type you ask for, or one a name read from an `X500DistinguishedName` already carries, can differ:

```csharp
var built = new X500NameBuilder().Add(Oids.GivenNameOid, UniversalTagNumber.PrintableString, "Sam");

built.Equals("2.5.4.42=Sam");                           //false: PrintableString vs UTF8String
built.EquivalentTo("2.5.4.42=Sam");                     //true
```

Reach for `EquivalentTo` unless you specifically need byte-for-byte identity.

### Method summary

|Method|Description|
|-|-|
|`SetCommonName`, `SetCountry`, `SetLocality`, `SetState`, `SetOrganization`, `SetStreetAddress`, `SetPostalCode`, `SetPhoneNumber`, `SetGivenName`, `SetSurname`, `SetTitle`, `SetSerialNumber`, `SetUserId`, `SetDistinguishedNameQualifier`|Set a single-valued attribute, replacing any existing value.|
|`SetOrganizationalUnits`, `SetDomainComponents`|Replace all values of a multi-valued attribute.|
|`AddOrganizationalUnit(s)`, `AddDomainComponent(s)`|Append to a multi-valued attribute.|
|`Add(oid, ...)`, `Set(oid, ...)`|Append or replace by OID. The value is encoded as the attribute's standard fixes, or as the `UniversalTagNumber` you pass. The OID may be an `Oid` or a string. `Set` keeps the position of the attribute it replaces.|
|`AddRelativeDistinguishedName(attributes)`|Append one multi-valued relative name.|
|`Remove(oid)`, `Clear()`|Remove attributes by OID, or all of them.|
|`GetCommonName`, `GetCountry`, ... `GetOrganizationalUnits`, `GetDomainComponents`|Read attribute values back.|
|`Create()`|Build the `X500DistinguishedName`. Also available as an implicit conversion.|
|`EquivalentTo(other, comparer = null)`|Compare against another builder, an `X500DistinguishedName` or a string, under an `X500NameComparer` member, or under any `IEqualityComparer<X500DistinguishedName>` passed explicitly. Defaults to `X500NameComparer.Values`.|
|`Equals(other)`|Compare encoded bytes against an `X500DistinguishedName` or a string.|
|`RelativeDistinguishedNames`|The relative names as an `ImmutableList<X500AttributeSet>`, each holding one or more `X500Attribute`s.|

---

## X509Certificate2 extension methods

These extension methods require the [FluentCertificates.Extensions](https://www.nuget.org/packages/FluentCertificates.Extensions) package and are found under the `FluentCertificates` namespace.

|Extension-Method|Description|
|-|-|
|`BuildChain()`|Starts a fluent `X509ChainBuilder` for building and verifying a chain for this certificate. See [Building a certificate chain](#building-a-certificate-chain).|
|`IsValidNow()`|Whether the current UTC time falls within the certificate's validity period.|
|`IsValidAt(DateTimeOffset atTime)`|Whether the given instant falls within the validity period. Both bounds are inclusive. There is no `DateTime` overload, because a `DateTime` carries no offset and its `DateTimeKind` would change the result.|
|`IsSelfSigned(bool verifySignature = false, X500NameComparer? comparer = null)`|Whether subject and issuer match. Pass `true` to also verify the certificate's signature against its own public key. See [Comparing names](#comparing-names) for the comparer, which defaults to `X500NameComparer.Values`. An overload takes any `IEqualityComparer<X500DistinguishedName>` instead, and requires it.|
|`IsIssuedBy(X509Certificate2 issuer, bool verifySignature = false, X500NameComparer? comparer = null)`|Whether the certificate names the given issuer. Pass `true` to also verify the signature, which is what distinguishes a genuine issuer from one merely claiming the name. See [Comparing names](#comparing-names) for the comparer, which defaults to `X500NameComparer.Values`. An overload takes any `IEqualityComparer<X500DistinguishedName>` instead, and requires it.|
|`CanSign()`|Whether the private key can actually be used for signing, as opposed to merely being associated with the certificate. Every "cannot sign" outcome returns `false` rather than throwing. Costs a key-store lookup. See [Find a certificate whose private key can actually sign](#find-a-certificate-whose-private-key-can-actually-sign).|
|`GetPrivateKey()`|Returns the private key as a `CertificateKey`, whatever its algorithm, classical or post-quantum. Reach a classical key through `.AsAsymmetricAlgorithm`. Every call returns a **new instance which you own and should dispose**; see [Key ownership](#key-ownership-and-disposal).|
|`GetSignatureAlgorithm()`|Returns the `SignatureAlgorithm` the certificate was signed with, combining key algorithm, hash and padding.|
|`GetToBeSignedData()`|The raw "to be signed" (TBS) bytes, i.e. what the issuer's signature covers.|
|`GetSignatureData()`|The raw signature bytes. Together with `GetToBeSignedData()` this allows verifying a signature yourself.|
|`Export()`|Returns a `CertificateExportBuilder`; see [Exporting Certificates](#exporting-certificates)|

---

## Building a certificate chain

`cert.BuildChain()` returns an immutable `X509ChainBuilder`. Configure it, then terminate with either
`Create()` (inspect the outcome) or `Export()` (verify and export in one step).

|Method|Description|
|-|-|
|`TrustRoot(params IEnumerable<X509Certificate2> roots)`|Trusts these certificates as the only valid roots (`X509ChainTrustMode.CustomRootTrust`). Never calling it leaves the system trust store in effect. Calling it is what replaces system trust, not the number of roots passed, so an empty set trusts no root at all rather than falling back.|
|`AddCertificates(params IEnumerable<X509Certificate2> certs)`|Offers extra certificates, typically intermediates, to path building via `ExtraStore`. Candidates only: an untrusted root stays untrusted however it arrives here.|
|`AllowInvalidTime()`|Ignores expired or not-yet-valid certificates anywhere in the chain. Structural and trust failures still fail.|
|`WithPolicy(Action<X509ChainPolicy> configure)`|Escape hatch for anything else: revocation checking, `ApplicationPolicy`, a custom `VerificationTime`, and so on. Applied after the builder's own settings, so it always wins; multiple calls run in registration order.|
|`Create()`|Builds the chain and returns a disposable `ChainResult`. Never throws on verification failure.|
|`Export()`|Builds, verifies, and returns a `CertificateExportBuilder` over the chain's certificates, leaf first. Throws `CryptographicException` naming the failed statuses when the chain does not verify, so a gap can never silently reach the exported file.|

Revocation defaults to `NoCheck`, so a chain build never reaches the network unless `WithPolicy` says so.

`ChainResult` owns the built chain and exposes `Verified`, `Chain`, `ChainStatus`, `EnsureVerified()`
(throws unless verified, otherwise returns itself) and `Export()`.

```csharp
//Verify and write a leaf-first fullchain in one line
leaf.BuildChain().TrustRoot(root).AddCertificates(mid).Export().AsPem().ToFile("fullchain.pem");

//Or inspect the outcome rather than throwing on it
using var result = leaf.BuildChain().TrustRoot(root).AddCertificates(mid).Create();
if (!result.Verified) {
    Console.WriteLine(String.Join("; ", result.ChainStatus.Select(x => x.Status)));
    return;
}
result.Export().WithPrivateKey().AsPkcs12().ToFile("bundle.pfx");
```

`ChainResult.Export()` does **not** verify, matching every other `Export()` in the library: exporting an
unverified result writes whatever was built, which for a partial chain is an incomplete bundle. Check
`Verified` first as above, or write `result.EnsureVerified().Export()`. Only `builder.Export()` verifies
on your behalf, because it is a one-liner with nowhere to intervene.

Neither terminator carries a private key until you ask, the same as every other export. Call
`WithPrivateKey()` for the leaf's, which is what a fullchain wants, or `WithAllPrivateKeys()` to include
any CA keys you happen to hold.

`builder.Export()` disposes its internal chain before returning, so it cannot hand out the chain's own
element certificates. Each element is mapped back to the instance you supplied through the certificate
itself, `TrustRoot(...)`, `AddCertificates(...)` or a `WithPolicy(...)` action that populated `ExtraStore`
or `CustomTrustStore`, which you already own and dispose. Only an element the platform supplied itself,
such as a root from the system store or an intermediate fetched via AIA, has no such instance and is
copied; that copy is keyless and must **not** be disposed by you (the same rule as `FilterPrivateKeys`;
see [Key ownership](#key-ownership-and-disposal)). `result.Export()` copies nothing, so keep the
`ChainResult` undisposed until that export terminates.

---

## X509Chain extension methods

These extension methods require the [FluentCertificates.Extensions](https://www.nuget.org/packages/FluentCertificates.Extensions) package and are found under the `FluentCertificates` namespace.

|Extension-Method|Description|
|-|-|
|`ToEnumerable()`|Returns the chain's certificates in **leaf-first** order, matching `X509Chain.ChainElements`. The root is therefore last.|
|`ToCollection(ExportKeys include = ExportKeys.None)`|As `ToEnumerable()`, but returns an `X509Certificate2Collection` and applies `FilterPrivateKeys(include)`. Keys are opt-in, as everywhere else.|
|`Export()`|Returns a `CertificateExportBuilder`; see [Exporting Certificates](#exporting-certificates)|

---

## X509Certificate2Collection extension methods

These extension methods require the [FluentCertificates.Extensions](https://www.nuget.org/packages/FluentCertificates.Extensions) package and are found under the `FluentCertificates` namespace.

|Extension-Method|Description|
|-|-|
|`ToEnumerable()`|Exposes the collection as an `IEnumerable<X509Certificate2>`, so the LINQ operators and the extension methods below can be used against it.|
|`Export()`|Returns a `CertificateExportBuilder`; see [Exporting Certificates](#exporting-certificates)|

---

## IEnumerable<X509Certificate2> extension methods

These extension methods require the [FluentCertificates.Extensions](https://www.nuget.org/packages/FluentCertificates.Extensions) package and are found under the `FluentCertificates` namespace.

|Extension-Method|Description|
|-|-|
|`ToCollection()`|Copies the sequence into a new `X509Certificate2Collection`.|
|`FilterPrivateKeys(ExportKeys include)`|Returns the sequence with private keys kept or stripped according to `include`. `ExportKeys.Primary` keeps only the first certificate's private key: a bare sequence has no anchor, so the primary one is taken to be the first.|
|`Export()`|Returns a `CertificateExportBuilder`; see [Exporting Certificates](#exporting-certificates)|

---

## AsymmetricAlgorithm extension methods

These extension methods require the [FluentCertificates.Extensions](https://www.nuget.org/packages/FluentCertificates.Extensions) package and are found under the `FluentCertificates` namespace.

|Extension-Method|Description|
|-|-|
|`ToPrivateKeyPemString(string? password = null)`|Returns the private key as a PEM-encoded string. When a password is supplied the key is encrypted.|
|`ToPublicKeyPemString()`|Returns the public key as a PEM-encoded string.|
|`ExportAsPrivateKeyPem(TextWriter writer, string? password = null)`|Writes the private key as PEM to a `TextWriter`, encrypting it when a password is supplied. Returns the key for chaining.|
|`ExportAsPrivateKeyPem(string path, string? password = null)`|Writes the private key as PEM to a file, encrypting it when a password is supplied. Returns the key for chaining.|
|`ExportAsPublicKeyPem(TextWriter writer)`|Writes the public key as PEM to a `TextWriter`. Returns the key for chaining.|
|`ExportAsPublicKeyPem(string path)`|Writes the public key as PEM to a file. Returns the key for chaining.|

---

## CertificateRequest extension methods

These extension methods require the [FluentCertificates.Extensions](https://www.nuget.org/packages/FluentCertificates.Extensions) package and are found under the `FluentCertificates` namespace.

|Extension-Method|Description|
|-|-|
|`ToPemString()`|Exports the `CertificateRequest` to a PEM string.|
|`ExportAsPem(string path)`|Exports the `CertificateRequest` to the specified PEM file.|
|`ExportAsPem(TextWriter writer)`|Exports the `CertificateRequest` in PEM format to the given `TextWriter`.|

---

## SSH certificate examples

The SSH types require the [FluentCertificates.Ssh](https://www.nuget.org/packages/FluentCertificates.Ssh) package and are found under the `FluentCertificates` namespace. The top-level `FluentCertificates` package does not include it, so install it separately.

The package issues and parses OpenSSH user and host certificates, as OpenSSH's `PROTOCOL.certkeys` specifies them. It also builds and parses key revocation lists (KRLs). It supports RSA keys, ECDSA keys on nistp256, nistp384 and nistp521, Ed25519 keys, and the experimental ML-DSA-44 + Ed25519 hybrid.

### Create a key

```csharp
using var ed25519 = SshKey.Create(SshKeyAlgorithm.Ed25519);
using var ecdsa = SshKey.Create(SshKeyAlgorithm.ECDsaP256);
using var rsa = SshKey.Create(SshKeyAlgorithm.RSA(3072));

//Wrapping a key you already hold hands it to the SshKey, which disposes it
using var wrapped = new SshKey(new CertificateKey(ECDsa.Create(ECCurve.NamedCurves.nistP384)));

Console.WriteLine(ed25519.PublicKey);   //ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA...
```

`SshKeyAlgorithm` names only key types OpenSSH supports: `Ed25519`, `ECDsaP256`, `ECDsaP384`, `ECDsaP521`,
and `RSA(keyLength)`, which defaults to 4096 bits. An RSA key signs with `rsa-sha2-512` unless told
otherwise. It never signs with SHA-1 `ssh-rsa`.

### Read a public key

```csharp
var key = SshPublicKey.Parse(File.ReadAllText("id_ed25519.pub").Trim());

Console.WriteLine(key.KeyType);          //ssh-ed25519
Console.WriteLine(key.Comment);          //alice@laptop
Console.WriteLine(key.GetFingerprint()); //SHA256:..., as ssh-keygen -l prints it
Console.WriteLine(key);                  //the line exactly as it was parsed
```

`SshPublicKey.Parse` reads one line of a `.pub` or `authorized_keys` file, without its line ending. It does
not accept a line that starts with `authorized_keys` options.

### Save and load a private key

Private keys are written in OpenSSH's own `OPENSSH PRIVATE KEY` format, the one `ssh-keygen` writes. It can
be plain or encrypted with a password. `ssh`, `ssh-add` and `ssh-keygen` load it for every key type.

```csharp
using var userCa = SshKey.Create(SshKeyAlgorithm.Ed25519);

File.WriteAllText("user_ca", userCa.ExportEncryptedOpenSshPrivateKeyPem("correct horse battery staple"));
File.WriteAllText("user_ca.pub", userCa.PublicKey + "\n");

using var loaded = SshKey.ImportFromEncryptedPem(File.ReadAllText("user_ca"), "correct horse battery staple");
```

`ExportOpenSshPrivateKeyPem` and `ImportFromPem` do the same without a password. An encrypted key uses what
`ssh-keygen` uses by default: `aes256-ctr`, keyed by `bcrypt_pbkdf` with 32 rounds. Import refuses any other
cipher.

PKCS#8 PEM also works, through `ExportPkcs8PrivateKeyPem` and `ExportEncryptedPkcs8PrivateKeyPem`.
`ImportFromPem` and `ImportFromEncryptedPem` read either format and take the first private key block they
find. An Ed25519 key in PKCS#8 needs OpenSSH 9.9 or later, and a hybrid key cannot be saved as PKCS#8 at all.
See [OpenSSH version compatibility](#openssh-version-compatibility).

### Issue a user certificate

The subject's `.pub` key is usually all you receive from the user, much like a signing request. The
principals, validity and extensions are yours to decide.

```csharp
//userCa is the CA's SshKey, loaded as above
using var cert = new SshCertificateBuilder()
    .SetCertificateAuthority(userCa)
    .SetPublicKey(File.ReadAllText("id_ed25519.pub").Trim())
    .SetKeyId("alice@example.com")
    .AddPrincipals("alice", "deploy")
    .SetValidity(DateTimeOffset.UtcNow.AddMinutes(-5), TimeSpan.FromHours(8))
    .AddExtensions(SshCertificateExtensions.PermitPty, SshCertificateExtensions.PermitAgentForwarding)
    .Create();

File.WriteAllText("id_ed25519-cert.pub", cert + "\n");
```

Name the certificate file after the private key with `-cert.pub` appended. `ssh -i id_ed25519` then finds
`id_ed25519-cert.pub` and presents it with no further configuration.

The two-argument `SetValidity` backdates the start here to tolerate clock skew. Without any validity, a
certificate is valid from an hour before the builder was created until an hour after. Without `SetSerial`,
each certificate gets a random serial number. The key ID is a free-form label that `sshd` writes to its logs.

### Issue a certificate with a new key

When no public key is set, `Create` generates a key pair and returns it in `SshCertificate.Key`. The key is
ECDSA on nistp384, the same default as `CertificateBuilder`. `SetKeyAlgorithm` chooses another, such as
`SshKeyAlgorithm.Ed25519`.

```csharp
using var cert = new SshCertificateBuilder()
    .SetCertificateAuthority(userCa)
    .AddPrincipal("alice")
    .AddExtension(SshCertificateExtensions.PermitPty)
    .SetValidity(TimeSpan.FromHours(8))
    .Create();

//ssh refuses a private key file that other users can read
File.WriteAllText("id_alice", cert.Key!.ExportOpenSshPrivateKeyPem());
if (!OperatingSystem.IsWindows()) {
    File.SetUnixFileMode("id_alice", UnixFileMode.UserRead | UnixFileMode.UserWrite);
}
File.WriteAllText("id_alice-cert.pub", cert + "\n");
```

Connect with `ssh -i id_alice alice@server1.example.com`. The certificate owns the generated key, so export
the key before disposing the certificate.

### Use a post-quantum hybrid key

`SshKeyAlgorithm.MLDsa44WithEd25519` is OpenSSH's `ssh-mldsa44-ed25519`. Each signature pairs ML-DSA-44 with
Ed25519, and it is valid only if both halves are. It works as a subject key or a CA key, and needs OpenSSH
10.6p1 or later. Like the X.509 post-quantum API, it reports `FLUENTCERT001` until you opt in.

```csharp
#pragma warning disable FLUENTCERT001
if (SshKeyAlgorithm.MLDsa44WithEd25519.IsSupported) {
    using var hybridCa = SshKey.Create(SshKeyAlgorithm.MLDsa44WithEd25519);
    File.WriteAllText("hybrid_ca", hybridCa.ExportEncryptedOpenSshPrivateKeyPem("correct horse battery staple"));

    using var cert = new SshCertificateBuilder()
        .SetCertificateAuthority(hybridCa)
        .SetKeyAlgorithm(SshKeyAlgorithm.MLDsa44WithEd25519)
        .AddPrincipal("alice")
        .Create();
}
#pragma warning restore FLUENTCERT001
```

ML-DSA comes from .NET 10, so the hybrid needs net10.0 and a platform that provides ML-DSA-44, such as
Windows or Linux with OpenSSL 3.5 or later. Elsewhere `IsSupported` is false, and creating a key or checking
a hybrid signature throws `PlatformNotSupportedException`. OpenSSH saves hybrid keys only in its own format,
so `ExportPkcs8PrivateKeyPem` refuses them.

### Issue a host certificate

```csharp
using var hostCert = new SshCertificateBuilder()
    .SetCertificateType(SshCertificateType.Host)
    .SetCertificateAuthority(hostCa)
    .SetPublicKey(File.ReadAllText("ssh_host_ed25519_key.pub").Trim())
    .AddPrincipals("server1.example.com", "server1")
    .SetValidity(DateTimeOffset.UtcNow.AddMinutes(-5), TimeSpan.FromDays(90))
    .Create();

File.WriteAllText("ssh_host_ed25519_key-cert.pub", hostCert + "\n");
```

The principals of a host certificate are the names clients connect to it by.

### Restrict a certificate to one command

This certificate is for an unattended backup job, so it never expires. `sshd` runs the forced command
whatever the client asks for. `source-address` limits the client addresses the certificate may be used
from. The CA is an RSA key, which signs with `rsa-sha2-512` unless `SetRsaHashAlgorithm` asks for
`rsa-sha2-256`.

```csharp
using var cert = new SshCertificateBuilder()
    .SetCertificateAuthority(rsaCa)
    .SetRsaHashAlgorithm(HashAlgorithmName.SHA256)   //rsa-sha2-256 in place of rsa-sha2-512
    .SetPublicKey(File.ReadAllText("backup.pub").Trim())
    .SetKeyId("nightly-backup")
    .SetSerial(1001)
    .AddPrincipal("backup")
    .SetValidForever()
    .SetForceCommand("/usr/local/bin/run-backup")
    .SetSourceAddresses("192.0.2.10", "198.51.100.0/24")
    .Create();

File.WriteAllText("backup-cert.pub", cert + "\n");
```

`SetValidForever` matches `ssh-keygen -V always:forever`. A later `SetNotBefore` or `SetNotAfter` bounds
one end again. `SetVerifyRequired` adds the third critical option OpenSSH defines, and `AddCriticalOption`
adds any other. An SSH implementation refuses a certificate carrying a critical option it does not
recognise.

### Configure sshd and ssh

Write each CA's public key to a file, as `user_ca.pub` is written above. Then point `sshd` at the files:

```text
# sshd_config
TrustedUserCAKeys /etc/ssh/user_ca.pub
HostKey /etc/ssh/ssh_host_ed25519_key
HostCertificate /etc/ssh/ssh_host_ed25519_key-cert.pub
RevokedKeys /etc/ssh/revoked.krl
```

Clients trust host certificates through a `@cert-authority` line in `known_hosts`. It names the hosts the CA
may vouch for, followed by the host CA's public key:

```text
@cert-authority *.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA...
```

`sshd` refuses public key authentication for every user when it cannot read its `RevokedKeys` file. A
client reads a KRL of revoked host keys through `RevokedHostKeys` in `ssh_config`.

### How this differs from ssh-keygen

`ssh-keygen -s` grants all five `permit-*` extensions unless told otherwise. `SshCertificateBuilder` adds no
extensions of its own, so a user certificate grants only what you name. Without `permit-pty`, `sshd` will
not allocate a terminal, which an interactive login needs. To grant what `ssh-keygen` grants by default:

```csharp
var interactive = new SshCertificateBuilder()
    .SetCertificateAuthority(userCa)
    .AddExtensions(
        SshCertificateExtensions.PermitX11Forwarding,
        SshCertificateExtensions.PermitAgentForwarding,
        SshCertificateExtensions.PermitPortForwarding,
        SshCertificateExtensions.PermitPty,
        SshCertificateExtensions.PermitUserRc);
```

Two defaults differ as well. `ssh-keygen` makes a certificate valid forever, while the builder's default
lasts two hours. `ssh-keygen` uses serial 0, while the builder draws a random serial.

### Parse and verify a certificate

```csharp
var trustedCa = SshPublicKey.Parse(File.ReadAllText("user_ca.pub").Trim());
using var cert = SshCertificate.Parse(File.ReadAllText("id_ed25519-cert.pub").Trim());

if (!cert.VerifySignature(trustedCa)) {
    throw new InvalidOperationException("Not signed by the trusted user CA");
}

Console.WriteLine($"{cert.CertificateType} certificate {cert.KeyId}, serial {cert.Serial}");
Console.WriteLine($"Principals: {String.Join(", ", cert.Principals)}");
Console.WriteLine($"Valid from {cert.NotBefore?.ToString() ?? "always"} to {cert.NotAfter?.ToString() ?? "forever"}");
foreach (var option in cert.CriticalOptions.Concat(cert.Extensions)) {
    Console.WriteLine($"{option.Name} {option.Value}");
}
```

`VerifySignature` returns `true` only when the certificate names the CA you passed and that CA's signature
over it is valid. It checks nothing else. Validity, principals, critical options and revocation are yours to
check against your own policy.

A certificate signed with SHA-1 `ssh-rsa` still parses, so you can read it and revoke it. Its
`SignatureAlgorithm` reads `ssh-rsa`, and `VerifySignature` always returns `false` for it. Reissue such a
certificate with `rsa-sha2-256` or `rsa-sha2-512`.

The parser accepts what OpenSSH accepts, including text that is not valid UTF-8. `KeyId`, `Principals`, and
each option's `Name` and `Value` decode such bytes as U+FFFD. `RawKeyId`, `RawPrincipals`, `RawName` and
`Data` hold the bytes exactly. `Value` is `null` for a flag, and for data that is not a single SSH string.
`SshCertificate.Load` and `RawData` take and give the binary form without the base64 line around it.

### Revoke keys and certificates

`SshKrlBuilder` builds a KRL for `sshd`'s `RevokedKeys`. It revokes certificates by serial number or key ID,
and it revokes keys outright.

```csharp
var userCa = SshPublicKey.Parse(File.ReadAllText("user_ca.pub").Trim());

var krl = new SshKrlBuilder()
    .SetVersion(42)                                      //raise it with every KRL you publish
    .SetComment("User CA revocations")
    .AddRevokedSerial(userCa, 1001)
    .AddRevokedSerials(userCa, 2000, 2099)
    .AddRevokedKeyId(userCa, "mallory@example.com")
    .AddRevokedKey(SshPublicKey.Parse(File.ReadAllText("stolen.pub").Trim()))
    .Create();

File.WriteAllBytes("revoked.krl", krl.RawData.ToArray());
```

Passing `null` as the CA revokes the serial or key ID for certificates from any CA. Revoking a key also
revokes every certificate for it. Revoking a CA's key revokes every certificate that CA signed.
`AddRevokedFingerprint` revokes a key by its hash, for when only its fingerprint is to hand. The builder
keeps no record between publications, so pass in the full set of revocations each time.

Serial 0 is refused with an `ArgumentOutOfRangeException`. OpenSSH refuses a whole KRL that revokes serial
0, which leaves `sshd` refusing every key login. Revoke a certificate with serial 0 by key ID or by key.

The KRL is not signed. OpenSSH 9.4 removed KRL signatures, and current versions skip a signature section
without checking it. Protect the file by other means, as you protect `sshd_config`.

`SshKrl.Load` reads a KRL from this builder or from `ssh-keygen -k`:

```csharp
var krl = SshKrl.Load(File.ReadAllBytes("revoked.krl"));
using var cert = SshCertificate.Parse(File.ReadAllText("id_ed25519-cert.pub").Trim());

bool revoked = krl.IsRevoked(cert);
```

`IsRevoked` decides as OpenSSH does. A certificate is revoked by its serial number or key ID under its own
CA or under any CA, by the key it certifies, or by its CA's key. `IsRevoked` does not verify the
certificate's signature. `Load` refuses what OpenSSH refuses, so a KRL that loads here revokes the same
things for `sshd`.

### OpenSSH version compatibility

- OpenSSH has read the `OPENSSH PRIVATE KEY` format since 6.5. The library's output is tested against
  OpenSSH 10.2 and 10.6p2.
- OpenSSH 9.9 and later load an Ed25519 private key in PKCS#8 PEM. OpenSSH 9.6 and 9.7 refuse it, and 9.8
  is untested. Ubuntu 24.04 ships 9.6.
- `ssh-mldsa44-ed25519` needs OpenSSH 10.6p1 or later on both ends. OpenSSH 10.4p1 and 10.5p1 used the name
  `ssh-mldsa44-ed25519@openssh.com`, which the library does not read or write.
- The net8.0 build references NSec 25.4.0, the last NSec release with a net8.0 build. The net9.0 and net10.0
  builds reference NSec 26.4.0. Each pulls in a different libsodium version.
- Under Native AOT, libsodium is emitted as a native library beside the executable. Deploy it with the
  executable.

### Key ownership for SSH keys

`SshKey` and `SshCertificate` are disposable. `SshPublicKey`, `SshKrl` and the two builders are not.

* An `SshKey` owns the key it wraps and disposes it. `new SshKey(certificateKey)` hands your
  `CertificateKey` over to it.
* Keys from `SshKey.Create`, `ImportFromPem` and `ImportFromEncryptedPem` are yours to dispose.
* `SetCertificateAuthority` never disposes the CA key, whichever overload you use. A `CertificateKey` or
  `AsymmetricAlgorithm` passed to it stays yours.
* An `SshCertificate` owns the key pair the builder generated for it, exposed as `Key`. Disposing the
  certificate disposes that key. A certificate issued for a public key you supplied, or one that was
  parsed, has no `Key`, and disposing it does nothing.

### What the SSH builder is responsible for

`SshCertificateBuilder` follows the same boundary as `CertificateBuilder`. Everything it consumes is yours
except the subject's public key, which plays the part of a signing request. Principals, validity, critical
options and extensions are your policy, and the builder does not judge them.

`Create` throws an `InvalidOperationException` in four cases:

- No certificate authority is set.
- The validity period does not end after it starts, or it starts or ends before 1970.
- `SetKeyAlgorithm` is set alongside a public key. The algorithm would otherwise be ignored.
- `SetRsaHashAlgorithm` is set for a CA that is not RSA. The hash would otherwise be ignored.

`AddExtension` and `AddCriticalOption` throw an `ArgumentException` for a name already present with a
different value. Adding the same name and value again changes nothing. Options and extensions are written
sorted by name, as `PROTOCOL.certkeys` requires, whatever order you added them in.

Two hazards are left with you:

- **An empty principal list.** `PROTOCOL.certkeys` defines it to mean the certificate is valid for any
  principal of its type. A host certificate with no principals is accepted for every host name its CA is
  trusted for. Name the principals unless that is what you intend.
- **User-only options in a host certificate.** `force-command` and the `permit-*` extensions have no effect
  in a host certificate, because OpenSSH ignores them there. The builder does not refuse them.

