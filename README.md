# 📖 FluentCertificates Overview

⚠️ **Note:** while version numbers are v0.x.y, this software is under initial development and there may be breaking changes in its API between minor versions. ⚠️

[![NuGet](https://img.shields.io/nuget/v/FluentCertificates.svg)](https://www.nuget.org/packages/FluentCertificates)
[![Build & Publish](https://github.com/lethek/FluentCertificates/actions/workflows/dotnet.yml/badge.svg)](https://github.com/lethek/FluentCertificates/actions/workflows/dotnet.yml)
[![GitHub license](https://img.shields.io/github/license/lethek/FluentCertificates)](https://github.com/lethek/FluentCertificates/blob/main/LICENSE)

FluentCertificates is a library for creating, loading, finding, and exporting certificates, built around an immutable fluent builder pattern. Use it to generate your own certificate chains, or just stand-alone self-signed certificates.

## NuGet packages

This project is published in several NuGet packages:

* [FluentCertificates](https://www.nuget.org/packages/FluentCertificates): Top-level package that imports the Builder, Extensions, Finder, and Loader packages.
* [FluentCertificates.Common](https://www.nuget.org/packages/FluentCertificates.Common): Types shared by the other packages, including `CertificateKey`, `KeyAlgorithm`, `SignatureAlgorithm`, `CertificateSigningRequest`, `CertificateRevocationList`, `X500NameComparer` and `Oids`.
* [FluentCertificates.Builder](https://www.nuget.org/packages/FluentCertificates.Builder): Provides `CertificateBuilder` for building certificates, plus `X509CrlBuilder` and `X500NameBuilder`. [Examples below](#certificatebuilder-examples)
* [FluentCertificates.Extensions](https://www.nuget.org/packages/FluentCertificates.Extensions): Provides extension methods for .NET's certificate, chain and key types, including `Export()` and `BuildChain()`. [Examples below](#exporting-certificates)
* [FluentCertificates.Loader](https://www.nuget.org/packages/FluentCertificates.Loader): Provides `CertificateLoader` for loading and finding certificates in files, PEM text, bytes, directories, X509Stores, certificates you already hold and sources of your own, and for loading keys, certificate signing requests and certificate revocation lists from files, PEM text, bytes and directories. [Examples below](#certificateloader-examples)
* [FluentCertificates.Finder](https://www.nuget.org/packages/FluentCertificates.Finder): A compatibility package holding the obsolete `CertificateFinder`, which the next release removes. [How to move](#moving-from-certificatefinder)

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
var csr = new CertificateLoader().AddFile("csr.pem").LoadCertificateSigningRequest();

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
var csr = new CertificateLoader()
    .AddFile("csr.pem")
    .LoadCertificateSigningRequest(CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions);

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

`LoadCertificateSigningRequest` verifies the request's signature, which is how a PKCS#10 request proves the requester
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

On Windows, a TLS server certificate also needs its key in the Windows key store, which the default does not do. See
`SetKeyStorageFlags` under "Choose a hash algorithm, RSA padding, serial number and key storage".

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
|`AddDirectoryName`, `AddDirectoryNames`|A `directoryName`, from an `X500DistinguishedName`, an `X500NameBuilder`, a string `X500NameBuilder` reads or a delegate over an `X500NameBuilder`.|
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

`GenerateKey()` makes a key without building a certificate. It returns a `CertificateKey` which you own and
should dispose. It throws `CryptographicException` for an invalid key size, and
`PlatformNotSupportedException` if the platform lacks the algorithm or curve. Some keys generate even though
`IsSupported` is `false`, because no certificate can be built from them.

```csharp
using var key = KeyAlgorithm.ECDsa(ECCurve.NamedCurves.nistP256).GenerateKey();

var pem = key.ExportPkcs8PrivateKeyPem();
```

### Choose a hash algorithm, RSA padding, serial number and key storage

Four settings shape how a certificate is signed and what comes back. None of them changes what the
certificate says about its holder.

|Method|Default|Effect|
|---|---|---|
|`SetHashAlgorithm`|SHA-384|The hash the signature uses.|
|`SetRSASignaturePadding`|`RSASignaturePadding.Pkcs1`|The padding for an RSA signature. Ignored for every other algorithm.|
|`SetSerialNumberGenerator`|18 bytes, 8 of them random|Supplies the serial number. The delegate runs once for each certificate created.|
|`SetKeyStorageFlags`|Not set|How the platform stores the private key of the certificate you get back.|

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
current user or the machine. Setting any value, including `DefaultKeySet`, makes `Create()` re-load the
certificate from a PKCS#12 export with those flags, so the certificate you get back is not the instance that was
signed.

```csharp
using var persisted = new CertificateBuilder()
    .SetSubject(b => b.SetCommonName("Example persisted certificate"))
    .SetKeyStorageFlags(X509KeyStorageFlags.PersistKeySet | X509KeyStorageFlags.Exportable)
    .Create();
```

With nothing set, a key the builder generates stays in memory and is never written to disk, and a key you
supply stays wherever it already is. Windows TLS refuses a key held in memory: using the certificate as
`SslServerAuthenticationOptions.ServerCertificate` fails the handshake with "the platform does not support
ephemeral keys". For a Windows TLS server certificate, set `X509KeyStorageFlags.UserKeySet`, which puts the
key in the current user's key store. That key is removed when the certificate is disposed, unless
`PersistKeySet` is also set, as in the example above. Add `Exportable` only if you need to export the key.
`X509KeyStorageFlags.EphemeralKeySet` keeps the key in memory, so the handshake fails as it does with
nothing set. `X509KeyStorageFlags.MachineKeySet` can fail in a process that is not elevated.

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
|`ExportSubjectPublicKeyInfoPem()`|The public key as PEM.|
|`ExportRawPublicKey()`|The uncompressed point of an elliptic-curve key, or an ML-DSA public key.|
|`ExportRawPrivateKey()`|The private scalar of an elliptic-curve key.|
|`GetKeyAlgorithm()`|The `KeyAlgorithm`, including the curve, RSA size or parameter set.|
|`ExportPkcs8PrivateKey()`|The private key as unencrypted DER.|
|`ExportPkcs8PrivateKeyPem()`|The private key as unencrypted PEM.|
|`ExportEncryptedPkcs8PrivateKeyPem(password)`|The private key as password-protected PEM, using AES-256-CBC, SHA-256 and 600,000 iterations.|
|`ExportEncryptedPkcs8PrivateKeyPem(password, parameters)`|The private key as password-protected PEM, with your settings.|

```csharp
var pem = key.ExportPkcs8PrivateKeyPem();

var protectedPem = key.ExportEncryptedPkcs8PrivateKeyPem(
    "hunter2",
    new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 100_000));
```

A `CertificateKey` also signs and verifies data, with one call for ECDSA, RSA and every post-quantum signing family.
Verifying needs only a public key, and a wrong or malformed signature returns `false`.

```csharp
byte[] signature = key.SignData(data);
bool valid = key.VerifyData(data, signature);
```

ECDSA and RSA use SHA-384 unless you name another `hashAlgorithm`. ECDSA signatures are IEEE P1363 unless you
name a `signatureFormat`, and RSA padding is PKCS#1 v1.5 unless you name a `padding`. Naming a choice the key's
family lacks throws `ArgumentException`. ECDH, ML-KEM and DSA keys throw `NotSupportedException`.

The `ToPrivateKeyPemString` and `ExportAsPrivateKeyPem` extension methods in
[AsymmetricAlgorithm extension methods](#asymmetricalgorithm-extension-methods) take an `AsymmetricAlgorithm`, so
they cannot export a post-quantum key. Use the methods above. `AsMLDsa`, `AsSlhDsa`, `AsMLKem`,
`AsCompositeMLDsa` and `AsAsymmetricAlgorithm` return the underlying key, or `null` when it is another kind.
Dispose the `CertificateKey` rather than anything reached through them. The `CertificateKey` members for
post-quantum types exist only when the library is built for .NET 10, and the export methods work on every
target framework for a classical key.

To read a key back from PEM, DER or a PFX, see [CertificateLoader examples](#certificateloader-examples).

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

### Advanced: signing with a key held in a TPM

A TPM key that .NET exposes as `RSA` or `ECDsa` goes straight into `SetKeyPair`, or arrives with the
certificate passed to `SetIssuer`. Do not call `SetKeyStorageFlags` when the key being certified is in the TPM:
applying flags exports that key, which a TPM does not allow, so `Create()` throws. A leaf with an ordinary key,
issued by a TPM-held CA, takes flags as usual.

#### Linux

This needs .NET 9 or later and the `tpm2-openssl` and `tpm2-tools` packages, and your user needs access to
`/dev/tpmrm0`. Create a signing key and make it persistent:

```bash
tpm2_createprimary -C o -c primary.ctx
tpm2_create -C primary.ctx -G ecc256:ecdsa-sha384 -u key.pub -r key.priv
tpm2_load -C primary.ctx -u key.pub -r key.priv -c key.ctx
tpm2_evictcontrol -C o -c key.ctx 0x81000001
```

```csharp
//A persistent key in the TPM, opened through OpenSSL's tpm2 provider
using var handle = SafeEvpPKeyHandle.OpenKeyFromProvider("tpm2", "handle:0x81000001");
using var tpmKey = new ECDsaOpenSsl(handle);

using var tpmCa = new CertificateBuilder()
    .SetUsage(CertificateUsage.CA)
    .SetSubject(b => b.SetCommonName("Example TPM-backed root CA"))
    .SetKeyPair(tpmKey)
    .Create();

//The issuer's key stays in the TPM; the leaf gets an ordinary generated key
using var leaf = new CertificateBuilder()
    .SetUsage(CertificateUsage.Server)
    .SetSubject(b => b.SetCommonName("*.fake.domain"))
    .SetIssuer(tpmCa)
    .Create();
```

An ECDSA key signs only with the hash it was created with. `ecdsa-sha384` matches the default of
`CertificateBuilder` and `X509CrlBuilder`. A key created without one signs only SHA-256, so call
`SetHashAlgorithm(HashAlgorithmName.SHA256)`. RSA keys (`-G rsa2048`, opened with `RSAOpenSsl`) are not
limited this way.

#### Windows

Create the key in the Microsoft Platform Crypto Provider, which keeps it in the TPM:

```csharp
//Creates the key once; later runs open it with CngKey.Open("example-ca", CngProvider.MicrosoftPlatformCryptoProvider)
using var cngKey = CngKey.Create(CngAlgorithm.ECDsaP256, "example-ca",
    new CngKeyCreationParameters { Provider = CngProvider.MicrosoftPlatformCryptoProvider });
using var windowsTpmKey = new ECDsaCng(cngKey);

using var windowsTpmCa = new CertificateBuilder()
    .SetUsage(CertificateUsage.CA)
    .SetSubject(b => b.SetCommonName("Example TPM-backed root CA"))
    .SetKeyPair(windowsTpmKey)
    .SetHashAlgorithm(HashAlgorithmName.SHA256)
    .Create();
```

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

`CertificateLoader` reads any CRL, not only ones built here:

```csharp
var crl = new CertificateLoader().AddFile("ca.crl.pem").LoadCertificateRevocationList();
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

Certificates the library returns to you are always yours. Nothing in a certificate search or the export
path disposes a certificate you can still reach.

A search does dispose certificates you can't reach: ones it loaded from a store or a file and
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

## CertificateLoader examples

`CertificateLoader` requires the [FluentCertificates.Loader](https://www.nuget.org/packages/FluentCertificates.Loader) package and is found under the `FluentCertificates` namespace.

`CertificateLoader` is where reading certificates starts. It loads and searches files, text and bytes you name,
directories, certificate stores, certificates you already hold and sources of your own. Like the other builders it is
immutable, so every `Add*` call returns a new loader and leaves the original alone. Nothing is read until you call a
load method or run a search.

Each `Add*` call adds a source, and `loader.Sources` lists them in the order added.
[`FindCertificates()`](#search-for-certificates) searches all of them, and the certificate load methods read all of
them too.

|Method|Adds|
|---|---|
|`AddFile(path, password?)`|A file, whether binary or PEM text.|
|`AddPem(text, password?)`|PEM text.|
|`AddData(bytes, password?)`|Bytes, whether binary or PEM text. The array is not copied, so keep it unchanged until you have loaded or searched.|
|`AddDirectory(dir, ...)`, `AddDirectories(...)`|The certificate, key, CSR and CRL files of a directory. See [Loading from a directory](#loading-from-a-directory).|
|`AddKeys(keys)`|Keys you hold as `CertificateKey`s, public or private. The loader never disposes them.|
|`AddRawPublicKey(bytes, algorithm)`|A public key held as raw bytes, as `KeyAlgorithm.ImportRawPublicKey` reads it.|
|`AddStore(...)`, `AddCertificates(...)`, `AddSource(...)`|Sources that hold certificates only. See [Loading from stores and your own certificates](#loading-from-stores-and-your-own-certificates).|

The format is worked out from the content, so a wrong file extension or PEM label does not matter. Each password
belongs to the source it is given with, and is never printed. The constructor takes an `IFileSystem` to read files
through, which lets a test avoid the disk.

### Load a certificate with its private key

```csharp
using var fromPem = new CertificateLoader()
    .AddFile("fullchain.pem")
    .AddFile("privkey.pem", "hunter2")
    .LoadCertificateWithPrivateKey();
using var fromPfx = new CertificateLoader().AddFile("server.pfx", "hunter2").LoadCertificateWithPrivateKey();
```

|Method|Returns|
|---|---|
|`LoadCertificate()`|One certificate, with its private key attached if you supplied one.|
|`LoadCertificateWithPrivateKey()`|The same, but it throws if there is no private key.|
|`LoadCertificates()`|Every certificate, leaf first and then its issuers. Private keys are attached to the certificates they match.|

You own the certificates and should dispose them. Certificates are read from X.509, PKCS#7 and PFX, each as PEM or
DER. They can be mixed with keys in one input or spread over several, in any order.

A private key selects the certificate it belongs to, even when that certificate is not the leaf. A CA with its private
key is therefore returned ahead of a leaf without one. If you supply no private key you get the leaf, meaning the
certificate that issued none of the others. If more than one certificate could still be meant, the load throws and lists
them, and [`FindCertificates()`](#search-for-certificates) is the way to pick one. A private key that you name and that
belongs to none of the certificates throws too. A certificate supplied twice counts once.

On Windows a loaded private key goes into the default key store, usually the current user's, because Windows TLS
refuses a key held only in memory. The key is removed when you dispose the certificate, and it cannot be exported unless you ask for
that:

```csharp
using var exportable = new CertificateLoader()
    .AddFile("server.crt")
    .AddFile("server.key")
    .SetKeyStorageFlags(X509KeyStorageFlags.Exportable)
    .LoadCertificate();
```

`SetKeyStorageFlags` applies to every certificate's private key, from a PFX or not. A directory can be given flags of
its own, which apply to the keys it supplies. A store or held copy of a certificate that already has its private key is
the one used, so neither a key from another source nor these flags apply to it. `EphemeralKeySet` keeps the key in memory. On other platforms the key stays
in memory by default.

### Loading from a directory

Every load method reads the files of each directory, so a certbot-style folder or the `/etc/ssl/certs` and
`/etc/ssl/private` layout works as it is. A private key in any file or directory is matched to its certificate in any
other. `LoadKey`, `LoadCertificateSigningRequest` and `LoadCertificateRevocationList` read a directory too.

```csharp
using var server = new CertificateLoader()
    .AddDirectory("/etc/letsencrypt/live/example.com")
    .LoadCertificateWithPrivateKey();
```

A file you name must be readable, but a file found in a directory is skipped when it cannot be read, holds nothing
recognised, needs another password, holds a damaged block of the kind being loaded or holds a private key the platform
cannot import. The load carries on, and the file
is reported to the directory's `OnLoadFailure`. A private key in a directory that belongs to no certificate is passed
over. The extensions read are those [listed for a search](#choosing-where-to-search), and `extensions` replaces them.

### Loading from stores and your own certificates

`LoadCertificate`, `LoadCertificateWithPrivateKey` and `LoadCertificates` also read stores, certificates you added with
`AddCertificates` and custom sources.

```csharp
using var cert = new CertificateLoader()
    .AddStore("MyService", StoreLocation.CurrentUser)
    .LoadCertificateWithPrivateKey();
```

A private key from any source is attached to its certificate from any of these. A certificate that already has a private
key keeps it. A store or a source usually holds several
certificates, so [`FindCertificates()`](#search-for-certificates) is often the better choice.

What a load returns is always yours to dispose. A certificate from `AddCertificates` or a custom source is returned as
a copy, and yours are never disposed or changed. Stores are not written to. A missing store yields nothing.

The key, CSR and CRL load methods pass these sources over.

### Load a key

```csharp
using var key = new CertificateLoader().AddFile("server.key").LoadKey();
using var protectedKey = new CertificateLoader().AddFile("server.pfx", "hunter2").LoadPrivateKey();
using var publicKey = new CertificateLoader().AddData(spkiBytes).LoadKey();
```

|Method|Returns|
|---|---|
|`LoadKey(family?)`|The key the inputs hold, whichever half is there. It is the private key when both halves of one key are present.|
|`LoadPrivateKey(family?)`|The private key. It throws if there is none.|

Both return a new `CertificateKey`, which you own and should dispose. `HasPrivateKey` is `false` for a public key,
which cannot sign, export a private key or be attached to a certificate.

Keys are read from PKCS#8, encrypted PKCS#8, SubjectPublicKeyInfo, the traditional RSA and EC formats, and PFX, each
as PEM or DER. A PFX supplies its private keys only. They never enter a key store, so they can always be exported.

Certificates and anything else that is not a key are passed over. Keys that do not belong together are refused unless
you name the family you want:

```csharp
#pragma warning disable FLUENTCERT001

//A file holding an ECDSA key and an ML-DSA key
var loader = new CertificateLoader().AddFile("both.pem", password);
using var classical = loader.LoadKey(KeyAlgorithmFamily.ECDsa);
using var postQuantum = loader.LoadKey(KeyAlgorithmFamily.MLDsa);
```

Elliptic-curve keys are read as ECDSA unless you ask for `KeyAlgorithmFamily.ECDiffieHellman`.

A key you already hold, or a public key held as raw bytes, is added as a source too:

```csharp
//Attach a generated key to the certificate a CA sent back for it
using var issued = new CertificateLoader().AddKeys(myKey).AddPem(certificatePem).LoadCertificateWithPrivateKey();

using var push = new CertificateLoader().AddRawPublicKey(point, KeyAlgorithm.ECDsa(ECCurve.NamedCurves.nistP256)).LoadKey();
```

A held key that cannot be exported, such as one in a hardware token, is attached as it is where the platform allows.
Otherwise the load throws `NotSupportedException`, as `LoadKey` does when it cannot copy one.

### Load a CSR or CRL

```csharp
var csr = new CertificateLoader().AddFile("csr.pem").LoadCertificateSigningRequest();
var crl = new CertificateLoader().AddFile("ca.crl").LoadCertificateRevocationList();
```

Each expects exactly one, as PEM or DER, and passes over other kinds of content. A damaged block of the kind you asked
for throws, even beside a good one.

A CSR's signature is verified and the extensions it requests are discarded, unless you pass
`CertificateRequestLoadOptions` that say otherwise. A CRL's signature is not checked until you call `VerifySignature`.

### Load asynchronously

```csharp
using var cert = await new CertificateLoader()
    .AddFile("fullchain.pem")
    .AddFile("privkey.pem", "hunter2")
    .LoadCertificateWithPrivateKeyAsync(cancellationToken);
```

Every load method has an `Async` counterpart, which takes an optional `CancellationToken` as its last parameter.
Results and errors are the same. Files are read asynchronously, and parsing them is still synchronous.

### Errors

A failed load throws `CryptographicException`, naming the input and what it holds, such as "Expected a key, but
fullchain.pem holds a certificate". A missing password and a wrong one give different messages. A key or CSR that the
platform or library cannot handle throws `NotSupportedException`, and a named file that cannot be read throws as it
would from .NET.

A named input in which nothing is recognised, such as an empty file, a truncated DER file or a PuTTY key, always throws,
even when the other inputs hold what you asked for. A file in a directory is skipped instead, as
[described above](#loading-from-a-directory).

Some private keys have to be converted first, and the error says how:

- PEM keys encrypted in OpenSSL's old format.
- PKCS#8 keys encrypted with a scheme .NET does not support, such as scrypt.
- DSA keys in the traditional format.
- RSA and ECDSA keys in OpenSSH's format.

Ed25519 keys cannot be loaded in any format.

### Search for certificates

`FindCertificates()` returns every certificate its sources hold, or the ones that match what you ask for.

#### Choosing where to search

|Method|Searches|
|---|---|
|`AddFile(...)`, `AddPem(...)`, `AddData(...)`|The file, PEM text or bytes you name, [listed above](#certificateloader-examples)|
|`AddCommonStores()`|`My`, `CA` and `Root` for `CurrentUser`, plus `My`, `CA`, `Root` and `WebHosting` for `LocalMachine`|
|`AddStore(...)`, `AddStores(...)`|An `X509Store`, or a store name and `StoreLocation`|
|`AddDirectory(dir, recurse)`, `AddDirectories(...)`|`.crt`, `.cer`, `.der`, `.pem`, `.ca-bundle`, `.pfx`, `.p12`, `.pkcs12`, `.p7b`, `.p7c`, `.key`, `.p8`, `.csr` and `.crl` files|
|`AddCertificates(...)`|Certificates you already hold in memory|
|`AddSource(...)`, `AddSources(...)`|A source of your own, [covered below](#advanced-write-your-own-source)|

```csharp
var loader = new CertificateLoader()
    .AddCommonStores()
    .AddDirectory("/etc/ssl/certs", recurse: true)
    .AddCertificates(alreadyLoaded);

var query = loader.FindCertificates();
```

`FindCertificates()` returns a `CertificateQuery` over the sources the loader holds at that moment. Nothing is read
until you enumerate it or call a method such as `First`. `loader.Sources` lists the sources in the order added.

A file, PEM text and bytes must be readable, as they must for a load. A search, like a load, throws when it reaches one
that is missing, holds nothing recognised, needs a password, holds a damaged block or holds a private key the platform
cannot import. With several such sources, which error comes first can differ between the two.

A search attaches a private key from any source to its certificate from any source, as a load does. To do this, it
reads every file, PEM text, data, directory and key source before the first result that may need a key, and decrypts
encrypted keys on each search.

Where a key is attached to a certificate from `AddCertificates` or a source of your own, the result is a copy, which you
own and should dispose. Yours is left as it was. A result with no key attached is your own instance.

Sources that compare as equal are read once, by a search or a load. A path spelled two ways, two copies of the same
bytes, or two calls to `AddCertificates` make two sources. Searching a directory's top level and searching its whole
tree are different searches, so adding both runs both.

A `searchPattern` narrows a directory by file name, and is the one filter that saves work: a file it
excludes is never opened or parsed. Everything else you can ask about a certificate needs the file read
first. The pattern narrows the extensions read rather than widening them, so by default `*.txt` finds nothing.

```csharp
var loader = new CertificateLoader().AddDirectory("/etc/ssl/certs", searchPattern: "ca-*.pem");
```

Every file is read by what it actually holds rather than by what its name or its PEM labels promised, and
a search reads the same certificate files as the load methods. PEM or DER, a single certificate,
several, a PKCS#7 bundle or a PFX: every combination is read under any of those names, because all of them turn
up under each in practice. Anything that is neither a certificate nor a private key is passed over. A damaged
certificate or private key is not, nor is a private key the platform cannot import, so the whole file is skipped and
reaches `OnLoadFailure`.

The name still decides one thing, which is whether a file holding no certificate reaches `OnLoadFailure`:

- A `.pem` or `.ca-bundle` file may hold none, or nothing at all.
- A `.key`, `.p8`, `.csr` or `.crl` file may hold none, but is reported when nothing in it is recognised.
- Under the other extensions above, a file holding no certificate is not what it claims, and is reported.

Pass `extensions` to read a list of your own in place of the one above. Files with other extensions are not opened.
An extension of your own is treated as `.key` is, and one from the list above keeps its rule.

```csharp
var loader = new CertificateLoader().AddDirectory("/opt/deploy/certs", extensions: [".cert", ".key"]);
```

Pass a `password` to read password-protected PKCS#12 files and encrypted private keys. One password covers
the directory, and a file it does not open is skipped like any other unreadable file.

```csharp
var loader = new CertificateLoader().AddDirectory("/opt/deploy/certs", password: pfxPassword);
```

A directory's PKCS#12 files are loaded with the flags set by `SetKeyStorageFlags`, or with
`X509KeyStorageFlags.DefaultKeySet` when none are set. Pass `keyStorageFlags` to choose other flags for one directory,
as a Windows service may need to:

```csharp
var loader = new CertificateLoader().AddDirectory(
    "/opt/deploy/certs",
    password: pfxPassword,
    keyStorageFlags: X509KeyStorageFlags.MachineKeySet);
```

On Windows, with `PersistKeySet`, each search leaves a stored key behind for every private key it loads, including
those of certificates that don't match and are disposed. Flags the platform rejects make every PKCS#12 file
be skipped, like one the password does not open.

A store or directory that is not there contributes nothing rather than failing the search. A directory or
subdirectory that cannot be read is skipped too, as is a file in a directory that cannot be parsed. To see what a
directory search skipped, give the source a handler:

```csharp
var certs = new CertificateDirectorySource("/etc/ssl/certs", recurse: true) {
    OnLoadFailure = (path, ex) => logger.LogWarning(ex, "Skipped {Path}", path)
};

var loader = new CertificateLoader().AddSource(certs);
```

`RemoveSource(...)`, `RemoveSources(...)` and `ClearSources()` narrow a loader that is already
configured. Sources compare by value, so you remove one by describing it rather than by holding on to
the instance you added.

```csharp
var withoutDirectories = loader.RemoveSources(x => x.Kind == "Directory");
```

#### Narrowing the search

`Where` hands your predicate to every source, so a source able to answer it natively can, and one that
cannot applies it itself. Both LINQ forms bind to it:

```csharp
query.Where(x => x.Certificate.Subject.Contains("example.com"));
from x in query where x.Certificate.HasPrivateKey select x.Certificate;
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

#### Searching asynchronously

`AsAsyncEnumerable` returns the same results in the same order, reads files asynchronously, and takes a
`CancellationToken`, so a recursive scan over a large tree can be abandoned.

```csharp
await foreach (var result in query.AsAsyncEnumerable(cancellationToken)) {
    Console.WriteLine(result.Certificate.Subject);
}
```

Every predicate-taking method above has an `Async` counterpart: `AnyAsync`, `AllAsync`, `FirstAsync`,
`FirstOrDefaultAsync`, `LastAsync`, `LastOrDefaultAsync`, `SingleAsync`, `SingleOrDefaultAsync` and
`CountAsync`, each taking an optional `CancellationToken`.

```csharp
var count = await query.CountAsync(x => x.Certificate.HasPrivateKey, cancellationToken);
```

Prefer these to async LINQ over `AsAsyncEnumerable`. A terminal that matches certificates without
returning them has to dispose them, and only these do.

The query is not itself an `IAsyncEnumerable<T>`, which is why `AsAsyncEnumerable` is a method. A type
implementing both sequence interfaces makes every LINQ operator ambiguous on .NET 10, where
`System.Linq.AsyncEnumerable` is part of the framework, so `query.Select(...)` and
`from x in query select x` would stop compiling. EF Core's `DbSet<T>` dropped `IAsyncEnumerable<T>` in
version 6 over the same ambiguity and offers `AsAsyncEnumerable` in its place.

#### Reading a result

Each result carries the `Certificate`, the `Source` that produced it, and a `Location` naming it within
that source: a full file path, a store's location and name, or a name such as `the PEM text #2` for PEM text and
bytes.

Results are never deduplicated, because where a certificate was found is part of the answer. The same
certificate in `CurrentUser\My` and `LocalMachine\My` is two results, and a file two overlapping
directory sources both reach is reported by each. To collapse them:

```csharp
query.DistinctBy(r => (r.Certificate.Thumbprint, r.Source.Kind, r.Location));
```

Certificates a search hands you are yours to dispose. Ones it loaded and then discarded it disposes
itself, and ones you supplied through `AddCertificates` it never touches. See
[Key ownership and disposal](#key-ownership-and-disposal).

#### Find a specific certificate by thumbprint

```csharp
const string thumbprint = "622A2B8374D9BBE3969B91EDBC8F5152783AFC78";

var result = new CertificateLoader()
    .AddCommonStores()
    .FindCertificates()
    .FirstOrDefault(x => x.Certificate.Thumbprint.Equals(thumbprint, StringComparison.OrdinalIgnoreCase));
```

The `result.Certificate` from a store or directory source is a new instance that you dispose, while one from
`AddCertificates` is your own instance and stays yours. See
[Key ownership and disposal](#key-ownership-and-disposal).

#### Find a valid certificate with matching subject, giving preference to included private keys

Both predicates go to the sources. The ordering runs afterwards, over the results that matched.

```csharp
var subject = new X500NameBuilder()
    .SetOrganization("My Org")
    .SetCountry("AU")
    .SetCommonName("fake.domain");

var cert = new CertificateLoader()
    .AddCommonStores()
    .FindCertificates()
    .Where(x => x.Certificate.IsValidNow())
    .Where(x => subject.EquivalentTo(x.Certificate.SubjectName, X500NameComparer.ValuesAnyOrder))
    .OrderBy(x => !x.Certificate.HasPrivateKey) //Ensure certs with private keys are listed before those without
    .Select(x => x.Certificate)
    .FirstOrDefault();
```

#### Find certificates by subject or issuer name

`WhereSubjectMatches` and `WhereIssuerMatches` narrow the search by name, using one of the
`X500NameComparer` members or any other `IEqualityComparer<X500DistinguishedName>`. See [Comparing names](#comparing-names) for the built-in
comparers and what each of them disregards.

```csharp
var issued = new CertificateLoader()
    .AddCommonStores()
    .FindCertificates()
    .WhereIssuerMatches(ca.SubjectName)
    .ToList();

//Loosen it to match names that differ only in case, spacing or Unicode spelling
var alsoMisspelled = new CertificateLoader()
    .AddCommonStores()
    .FindCertificates()
    .WhereIssuerMatches(ca.SubjectName, X500NameComparer.Folded)
    .ToList();
```

Both default to `X500NameComparer.Values`, which disregards how the characters were encoded but nothing
else, and answers the same on every runtime.

Both also take the name as a string, read as [`X500NameBuilder`](#x500namebuilder-examples) reads one:

```csharp
var matches = new CertificateLoader()
    .AddCommonStores()
    .FindCertificates()
    .WhereSubjectMatches("CN=example.com, O=Example Pty Ltd")
    .ToList();
```

#### Find a certificate whose private key can actually sign

`HasPrivateKey` only reports that the certificate carries metadata naming a key. Picking an issuer on
that basis can select one whose key container was deleted, whose key ACL excludes you, or whose token
is absent, and the failure then surfaces much later as `CryptographicException: Keyset does not exist`
from somewhere unrelated. `CanSign()` resolves the key instead, so the dud is rejected at selection
time:

```csharp
var ca = new CertificateLoader()
    .AddCommonStores()
    .FindCertificates()
    .Where(x => subject.EquivalentTo(x.Certificate.SubjectName, X500NameComparer.ValuesAnyOrder))
    .Select(x => x.Certificate)
    .FirstOrDefault(x => x.CanSign());
```

It reaches the key store, so it costs far more than the property read it replaces. Narrow by subject or
thumbprint first and apply it last, as above.

#### Advanced: write your own source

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

var result = new CertificateLoader()
    .AddSource(new EnvironmentCertificateSource("TLS_CERT_"))
    .FindCertificates()
    .FirstOrDefault(x => x.Certificate.IsValidNow());
```

`Enumerate` receives the `CertificateFilter` the caller built with `Where`. Apply as much of it as your
source can answer cheaply and ignore the rest: **returning more than matches is always correct, and
returning less never is.** `AbstractCertificateSource` applies the filter in full afterwards, so a source that pushes
nothing down still gives the right answer and only costs speed. To translate a predicate into a native
query, read `filter.Predicates`, each of which carries the expression tree and a delegate compiled once.

Yielding a batch hands its certificates over. The ones that match reach the caller, and every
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
value, and a search deduplicates sources on that, so two sources describing the same thing are
searched once.

### Moving from CertificateFinder

`CertificateFinder` is obsolete, and the next release removes the `FluentCertificates.Finder` package. Reference
`FluentCertificates.Loader` instead, then:

- Replace `new CertificateFinder()` with `new CertificateLoader()`. Every method that adds, removes or clears sources
  keeps its name.
- Call `FindCertificates()` before `Where`, the name matchers, the terminals, `AsAsyncEnumerable` or enumeration.
  `Filter` is now on the query it returns.
- Replace `with { Sources = x }` with `ClearSources().AddSources(x)`.

Result, source and filter types keep their names.

```csharp
//Before
var before = new CertificateFinder().AddCommonStores().FirstOrDefault(x => x.Certificate.HasPrivateKey);

//After
var after = new CertificateLoader().AddCommonStores().FindCertificates().FirstOrDefault(x => x.Certificate.HasPrivateKey);
```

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

//Renders as .NET does in X509Certificate2.Subject, which differs between platforms
Console.WriteLine(subject.ToString());

//Renders as RFC 4514, most specific first and the same on every platform
Console.WriteLine(subject.ToRfc4514String());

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

A string is read as [RFC 4514](https://www.rfc-editor.org/rfc/rfc4514) or as .NET writes a name in
`X509Certificate2.Subject`, the same way on every platform. Spaces are allowed after `,` and around `+`, but
not before `,` or around `=`, and there is no `;` separator. A value may be quoted, with `""` standing for a
quote mark. The keywords are those of RFC 4514 and those .NET writes for common name attributes, such as `S`, `E` and
`SERIALNUMBER`. .NET has names for many more attribute types, which are not read; write those as an OID. A string that does not conform throws `FormatException`.

A backslash outside quotes is read as an escape, but .NET writes one as an ordinary character, so a `Subject`
holding a backslash may fail to read or read as a different name. Compare `SubjectName` for those. The `#` form
of an octet string holds only its content.

Values are encoded as `UTF8String`, except the attributes whose standard fixes another type: a country, serial
number, DN qualifier, telephone number and destination indicator are `PrintableString`s, an X.121 address and
international ISDN number are `NumericString`s, and a domain component and email address are `IA5String`s.
A value written as `#` and hex digits is a BER encoding, which is rewritten as DER and kept as raw bytes, or
read as a string when it is one.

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

`Equals`, `==` and `!=` compare a builder with a string or an `X500DistinguishedName` by the `Values` rule:

```csharp
var name = new X500NameBuilder("CN=example.com,C=AU");

var matches = cert.Subject == name;
var matchesName = cert.SubjectName == name;
```

A builder then has to be tested for null with `is null`, since `== null` is ambiguous.

Between two builders, `Equals` and `==` are stricter: the ASN.1 string type of each value counts. The setters
and the string parser choose a string type the same way, so they agree. A string type you ask for, or one a
name read from an `X500DistinguishedName` already carries, can differ:

```csharp
var built = new X500NameBuilder().Add(Oids.GivenNameOid, UniversalTagNumber.PrintableString, "Sam");

built.Equals(new X500NameBuilder("2.5.4.42=Sam"));      //false: PrintableString vs UTF8String
built.Equals("2.5.4.42=Sam");                           //true
```

Use `EquivalentTo` to choose the comparer.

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
|`Equals(other)`, `==`, `!=`|Compare values against an `X500DistinguishedName` or a string.|
|`ToRfc4514String()`|The name as RFC 4514, the same on every platform.|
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

