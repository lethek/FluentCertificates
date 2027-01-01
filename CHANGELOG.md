# FluentCertificates Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

While the version number remains below 1.0.0 this library is under initial development, and
breaking changes may occur between minor versions.

Entries for v0.14.0 and earlier were reconstructed from the release history, so they summarise each
release rather than record it as it happened.

## [Unreleased]

## [0.30.0] - 2027-01-01

### Added

- `X500NameBuilder.ToRfc4514String`.
- `==` and `!=` between `X500NameBuilder` and a `string` or `X500DistinguishedName`.
- `CertificateQuery.WhereSubjectMatches` and `WhereIssuerMatches` overloads taking a distinguished name string.

### Changed

- The distinguished name string parser also reads what .NET writes in `X509Certificate2.Subject`.
- **Breaking:** `X500NameBuilder.ToString` and the `string` conversion return `X500DistinguishedName.Name` in place of an RFC 4514 style string.
- **Breaking:** `X500NameBuilder.Equals(string)` and `Equals(X500DistinguishedName)` compare values rather than encoded bytes.
- **Breaking:** `== null` and `!= null` on an `X500NameBuilder` are ambiguous and no longer compile.
- **Breaking:** `X500Attribute` and `X500AttributeSet` move from the `FluentCertificates.Builder` package to the `FluentCertificates.Common` package.
- **Breaking:** `CertificateLoader` is renamed to `CertificateFinder`, and moves with its sources and results from the `FluentCertificates.Loader` package to the `FluentCertificates.Finder` package.

### Removed

- **Breaking:** The obsolete `CertificateFinder` adapter, including its search methods, which `FindCertificates()` provides.
- **Breaking:** The `FluentCertificates.Loader` package, replaced by `FluentCertificates.Finder`.

## [0.29.0] - 2027-01-01

### Added

- `CertificateLoader`, in the new `FluentCertificates.Loader` package, which loads and searches certificates from files, PEM text, bytes, directories, stores, held certificates and custom sources, loads keys, certificate signing requests and certificate revocation lists from files, PEM text, bytes and directories, takes held keys and raw public keys as sources, and attaches every private key to its certificate from any source.
- `CertificateKey.HasPrivateKey`.
- `KeyAlgorithm.GenerateKey`.
- `CertificateKey.ExportEncryptedPkcs8PrivateKeyPem(password)`, which uses the library's default encryption settings.
- `CertificateKey.ExportSubjectPublicKeyInfoPem`.
- `CertificateKey.SignData` and `VerifyData`.
- `CertificateKey.GetKeyAlgorithm`, `ExportRawPublicKey` and `ExportRawPrivateKey`, and `KeyAlgorithm.ImportRawPublicKey`.
- `CertificateDirectorySource.Extensions`, which replaces the file extensions a directory reads.

### Changed

- **Breaking:** `CertificateKey.CanSign` is `false` for a public key.
- `AbstractCertificateSource`, the store, directory and collection sources, `CertificateBatch`, `CertificateFilter`, `CertificateFinderPredicate` and `CertificateFinderResult` move from the `FluentCertificates.Finder` package to the `FluentCertificates.Loader` package.
- **Breaking:** `CertificateFinder.AddDirectory` and `AddDirectories` take a `keyStorageFlags` parameter for the private keys of a directory, also available as `CertificateDirectorySource.KeyStorageFlags`, which is null unless set.
- `CertificateFinder` reads every file by its content, whatever its extension or PEM labels.
- `CertificateFinder` reads `.key`, `.p8`, `.csr` and `.crl` files.
- **Breaking:** `CertificateFinder` skips and reports a file holding a damaged certificate or private key block, an encrypted key it cannot open or a private key the platform cannot import.
- **Breaking:** `CertificateFinder` attaches a private key found in any file or directory to its certificate from any source.
- **Breaking:** `CertificateBuilder.KeyStorageFlags` is nullable, and an explicit `DefaultKeySet` is applied in place of being ignored.
- **Breaking:** `CertificateKey`, `KeyAlgorithm`, `KeyAlgorithmFamily`, `SignatureAlgorithm`, `CertificateSigningRequest`, `CertificateRevocationList`, `RevokedCertificate`, `CrlDistributionPoint` and `CrlCoverage` move to the `FluentCertificates.Common` package.
- Bumped `TestableIO.System.IO.Abstractions` to 23.1.1.

### Deprecated

- `CertificateFinder` and the `FluentCertificates.Finder` package, replaced by `CertificateLoader`.

### Removed

- **Breaking:** `CertificateSigningRequest.FromPem` and `FromDer`.
- **Breaking:** `CertificateRevocationList.Load` and `LoadPem`.

### Fixed

- A cancelled asynchronous search of an empty or missing directory with `CertificateFinder` throws `OperationCanceledException`.
- On Windows under .NET 8, the first certificate with a private key read from a PFX can be used for TLS.
- On Windows, `CertificateKey.CopyToCertificate` accepts a certificate whose elliptic-curve point is compressed.
- On Windows, signatures can be verified against an issuer whose elliptic-curve point is compressed.
- The exception from `CertificateBuilder.Create` names `SetKeyStorageFlags` when the flags cannot be applied, such as to a TPM-held key.

### Security

- Bumped `System.Security.Cryptography.Pkcs` to 10.0.16 for net9.0 and net10.0.

## [0.28.0] - 2026-12-09

### Changed

- **Breaking:** `CertificateBuilder` generates an ECDsa nistP384 key by default, in place of RSA-4096.
- **Breaking:** `CertificateBuilder` and `X509CrlBuilder` sign with SHA-384 by default, in place of SHA-256. A DSA key now needs `SetHashAlgorithm` with SHA-1 or SHA-256.
- **Breaking:** `KeyAlgorithm.ECDsa()` and `KeyAlgorithm.ECDiffieHellman()` default to nistP384, in place of nistP256.
- **Breaking:** A key usage extension whose value does not decode is refused whether or not a `CertificateUsage` profile is set.
- **Breaking:** `KeyAlgorithm.Default` returns ML-DSA-87, ML-KEM-1024 and ML-DSA-87 with ECDSA P-384 for the ML-DSA, ML-KEM and Composite ML-DSA families, in place of ML-DSA-65, ML-KEM-768 and ML-DSA-65 with ECDSA P-256.

## [0.27.0] - 2026-11-26

### Changed

- **Breaking:** `CertificateRevocationList.VerifySignature`, and `IsIssuedBy` and `IsSelfSigned` with `verifySignature`, throw `NotSupportedException` for a post-quantum signature on .NET 8 and 9 in place of returning `false`.
- Bumped `TestableIO.System.IO.Abstractions` to 23.1.0, and `System.Collections.Immutable` to 10.0.15 for net9.0 and net10.0.

### Fixed

- `X509CrlBuilder` and `RevokedCertificate` compare by value, so two identically-configured instances are equal and share a hash code, where their serial numbers, entries and extension lists previously compared by reference.

## [0.26.0] - 2026-11-03

### Added

- `X509CrlBuilder`, which builds and signs full, partitioned, delta and indirect CRLs.
- `CertificateRevocationList`, which loads a CRL from DER, BER or PEM, reads its revoked certificates and extensions, and verifies its signature.
- `RevokedCertificate`, `CrlDistributionPoint` and `CrlCoverage`, describing a CRL entry and a CRL's address and coverage.
- `CertificateBuilder.SetCrlDistributionPoints` overloads taking `CrlDistributionPoint`, which also set the Freshest CRL extension for delta CRL addresses.
- `Oids.InvalidityDate`, `DeltaCrlIndicator`, `IssuingDistributionPoint` and `CertificateIssuer`.

### Changed

- `CertificateBuilder.SetCrlDistributionPoints` with addresses as strings removes a Freshest CRL extension set earlier.
- **Breaking:** `CertificateBuilder.SetCrlDistributionPoints` with addresses as strings throws `ArgumentException` in place of `CryptographicException` for a non-ASCII address, and for an empty address, which it previously accepted.
- **Breaking:** `X509Certificate2Extensions.IsIssuedBy` and `IsSelfSigned` with `verifySignature` throw `NotSupportedException` for an RSASSA-PSS signature whose parameters are not the ones .NET verifies, in place of returning `false`.

### Fixed

- `X509Certificate2Extensions.IsIssuedBy` with `verifySignature` returns `false` in place of throwing `NullReferenceException` or `CryptographicException` when the issuer's key is of a different kind than the signature algorithm.
- `X509Certificate2Extensions.GetSignatureAlgorithm` and `CertificateSigningRequest.GetSignatureAlgorithm` read an RSASSA-PSS signature with an empty parameter sequence as SHA-1, and throw `NotSupportedException` for absent or unreadable parameters or an unrecognised hash, in place of `AsnContentException` or `CryptographicException`.
- `CertificateSigningRequest.FromDer` and `FromPem` with `SkipSignatureValidation` load an RSASSA-PSS request with an unrecognised hash in place of throwing `CryptographicException`.

## [0.25.0] - 2026-11-02

### Added

- A package icon on all five packages.

### Changed

- Bumped `System.Security.Cryptography.Pkcs`, `System.Collections.Immutable` and `TestableIO.System.IO.Abstractions` to their latest versions for each target framework's major.
- **Breaking:** `X509NameConstraintExtension` throws `ArgumentException` when both lists are null or a list that is supplied is empty.
- **Breaking:** `GeneralNameListBuilder.AddUri` and `AddUris` throw `ArgumentException` for a relative `Uri`, which previously failed when the name was encoded.

### Fixed

- The `[Obsolete]` message on `X500NameBuilder.SetEmail` names `CertificateBuilder.SetSubjectAlternativeNames` with `GeneralNameListBuilder.AddEmailAddress` in place of a `SetEmail` method that does not exist.
- The `ExportAsPem`, `ExportAsPrivateKeyPem` and `ExportAsPublicKeyPem` overloads taking a file path replace an existing file in place of overwriting only its start.
- Disposing a `ChainResult` disposes the chain's element certificates.
- The `GeneralNameListBuilder` DNS name, email address, URI and IP address methods, `X509NameConstraintExtension` and `CertificateBuilder.SetSubjectAlternativeNames` throw `ArgumentNullException` for a null argument in place of `NullReferenceException`.

## [0.24.0] - 2026-11-02

### Added

- `X500NameComparer` overloads of `X500NameBuilder.EquivalentTo`, `CertificateFinder.WhereSubjectMatches` and `WhereIssuerMatches`, and `X509Certificate2Extensions.IsIssuedBy` and `IsSelfSigned`, defaulting to `X500NameComparer.Values`.

### Changed

- **Breaking:** The overloads of those methods taking an `IEqualityComparer<X500DistinguishedName>` require it and throw `ArgumentNullException` for null, in place of defaulting to `X500NameComparer.Values`.

### Removed

- **Breaking:** `X500RelativeDistinguishedNameExtensions.GetSingleElementValueEncoding`, with no replacement.
- The dependency on `SideData`.

## [0.23.0] - 2026-11-01

### Added

- `CertificateBuilder.SetAuthorityInformationAccess`, `SetCrlDistributionPoints` and `SetCertificatePolicies`. `SetCertificatePolicies` accepts `Oid`s or raw OID strings. `SetCrlDistributionPoints` and `SetCertificatePolicies` can mark the extension critical.
- `X509CertificatePolicyExtension` encodes the Certificate Policies extension.
- `Oids.DomainValidatedCertPolicy`, `OrganizationValidatedCertPolicy`, `IndividualValidatedCertPolicy`, `ExtendedValidationCertPolicy`, `ExtendedValidationCodeSigningCertPolicy` and `CodeSigningRequirementsCertPolicy`, the CA/Browser Forum's certificate policy identifiers.
- `Oids.SubjectInformationAccess`, `Oids.SubjectDirectoryAttributes` and `Oids.FreshestCrl`.
- `Oids` has a cached `Oid` property for every OID constant, not just a subset.
- `CertificateBuilder.UseCertificateSigningRequest` issues a certificate from a received CSR, taking its subject and public key. An overload takes a predicate deciding which requested extensions the CA honours.
- `X500NameComparer`, an `IEqualityComparer<X500DistinguishedName>` with the members `Exact`, `Values`, `ValuesAnyOrder`, `Folded` and `FoldedAnyOrder`, and a `CanFold` property.
- `CertificateFinder.WhereSubjectMatches` and `WhereIssuerMatches` narrow a search to certificates whose subject or issuer matches a given name, taking any `IEqualityComparer<X500DistinguishedName>`.
- `CertificateUsage.CrlSigning`, a dedicated CRL issuer profile asserting only `cRLSign`.
- `GeneralNameListBuilder.AddOtherName`, `AddUserPrincipalName`, `AddDirectoryName` and `AddRegisteredId`, with plural overloads, for the `otherName`, `directoryName` and `registeredID` general names.
- `X500Attribute` and `X500AttributeSet`, and `X500NameBuilder.AddRelativeDistinguishedName`, for multi-valued relative distinguished names and values held as raw DER.

### Changed

- Bumped `System.Security.Cryptography.Pkcs`, `System.Collections.Immutable`, `SideData` and `TestableIO.System.IO.Abstractions` to their latest versions.
- Marked all five packages `IsAotCompatible`. Native AOT publishing does not work yet: see [#104](https://github.com/lethek/FluentCertificates/issues/104).
- **Breaking:** A certificate or signing request is issued with the criticality RFC 5280 requires of an extension, whatever criticality was supplied for it.
- **Breaking:** A certificate or signing request is refused when a basic constraints or key usage extension contradicts the `CertificateUsage` profile about whether the certificate is a certificate authority or may sign certificates, or carries a value that does not decode, or that carries further bytes after the value it encodes.
- **Breaking:** `CertificateBuilder.CreateCertificateSigningRequest` refuses a request signed by a key other than the one it certifies, since a PKCS#10 signature exists to prove the requester holds that key.
- **Breaking:** A certificate or signing request with an `Issuer` set is refused when an Authority Key Identifier extension names a key other than the `Issuer`'s, or carries no readable key identifier, whether it was added directly or accepted out of a signing request.
- **Breaking:** `CertificateBuilder.AddExtension`, `AddExtensions` and `SetExtensions` now replace any extension already present under the same OID, regardless of its runtime type, and the `Usage` profile's own generated extensions are replaced the same way.
- **Breaking:** `CertificateBuilder.AddExtensions` and `SetExtensions` take `params IEnumerable<X509Extension>` in place of their `params X509Extension[]` and `IEnumerable<X509Extension>` overload pairs.
- **Breaking:** A certificate or signing request is refused when its `Issuer` publishes a Subject Key Identifier whose value does not decode, rather than naming that issuer by bytes taken from the value without decoding it.
- **Breaking:** `CertificateBuilder.SetSubjectAlternativeNames` discards any Subject Alternative Name extension already on the builder, so the last call to name the certificate's alternative names is the one issued.
- **Breaking:** A certificate with an empty `Subject` and no Subject Alternative Name is refused, as RFC 5280 s4.2.1.6 requires that extension of one. A signing request is not.
- **Breaking:** A certificate or signing request is refused when a Subject Alternative Name extension carries no entries, or does not decode.
- **Breaking:** Setting `CertificateBuilder.Usage` discards any basic constraints, key usage or extended key usage extension already on the builder, and setting `PathLength` discards any basic constraints extension when the `Usage` is `CertificateUsage.CA`, whether set through `SetUsage`/`SetPathLength`, an object initializer or a `with` expression. `SetKeyPair`, `SetPublicKey` and `SetKeyAlgorithm` each discard any Subject Key Identifier extension. The last call to state any of them is the one issued.
- **Breaking:** `CertificateBuilder.KeyAlgorithm` is get-only; set it through `SetKeyAlgorithm`, which also clears any key already set.
- **Breaking:** Removed `X509AuthorityKeyIdentifierExtension`, superseded by .NET's own `System.Security.Cryptography.X509Certificates.X509AuthorityKeyIdentifierExtension`.
- **Breaking:** `X500NameBuilder.EquivalentTo` takes an `IEqualityComparer<X500DistinguishedName>`, defaulting to `X500NameComparer.Values`, in place of its `bool orderMatters` parameter.
- **Breaking:** `X500NameBuilder.RelativeDistinguishedNames` is an `ImmutableList<X500AttributeSet>` in place of a list of tuples.
- **Breaking:** `X500NameBuilder(string)`, `Equals(string)`, `EquivalentTo(string)` and `GeneralNameListBuilder.AddDirectoryName(string)` read the strict RFC 4514 string form in place of `X500DistinguishedName`'s platform-dependent parser. The constructor and `AddDirectoryName` throw `FormatException` for a string that does not conform, and `Equals` and `EquivalentTo` return false.
- **Breaking:** `X500NameBuilder(X500DistinguishedName)` and `CertificateBuilder.SetSubject(X500DistinguishedName)` throw `CryptographicException` for a name that is not valid ASN.1, or holds a UTF8String or BMPString that is not valid text.
- **Breaking:** `X500NameBuilder.Add`, `Set` and the `Set*` methods throw `ArgumentException` at the call for a value its string type cannot hold, in place of `Create` throwing `EncoderFallbackException`.
- **Breaking:** `X500NameBuilder.Set` and the `Set*` methods replace the RDNs they overwrite in place, in place of moving them to the end of the name.
- **Breaking:** `X500NameBuilder.SetGivenName`, `SetSurname`, `SetStreetAddress` and `SetPostalCode` encode as UTF8String in place of PrintableString.
- **Breaking:** `X500NameBuilder.Add` and `Set` without a `valueEncoding` encode country, serial number, DN qualifier, telephone number and destination indicator as PrintableString, X.121 address and international ISDN number as NumericString, and domain component and email address as IA5String, in place of UTF8String.
- **Breaking:** `X500NameBuilder.Set(Oid, UniversalTagNumber, ...)` and `Set(string, UniversalTagNumber, ...)` no longer default `valueEncoding` to UTF8String.
- **Breaking:** `X500NameBuilder.ToString` returns a string in the RFC 4514 style in place of `X500DistinguishedName.Name`.
- **Breaking:** `GeneralNameListBuilder.AddEmailAddresses`, `AddDnsNames`, `AddUris` and `AddIPAddresses` take `params IEnumerable<T>` in place of `params T[]`.
- **Breaking:** `X509Certificate2Extensions.IsIssuedBy` and `IsSelfSigned` take an `IEqualityComparer<X500DistinguishedName>`, defaulting to `X500NameComparer.Values`, in place of comparing the encoded names byte for byte.
- **Breaking:** `SignatureAlgorithm.ForPostQuantum` renamed to `CreateForPostQuantum`.
- **Breaking:** `CertificateBuilder.Validate`, `Create`, `CreateCertificateRequest` and `CreateCertificateSigningRequest` throw `InvalidOperationException` for a builder configuration that cannot produce a certificate, in place of `ArgumentException`, `ArgumentNullException` and `ArgumentOutOfRangeException`.
- **Breaking:** A certificate or certificate request is refused when the `CertificateUsage` profile asserts a signing key usage and the certified key cannot sign, `CertificateBuilder.CreateCertificateRequest` included.
- **Breaking:** `CertificateExportBuilder.AsPkcs12`, `AsPem`, `AsPkcs7`, `AsPkcs7Pem` and `AsCert` throw `InvalidOperationException` when there is nothing to export or the `Anchor` is not among the certificates, in place of `ArgumentException`.

### Fixed

- `CertificateBuilder.AddExtension`, `AddExtensions` and `SetExtensions` refuse a `null` extension at the call that supplied it, rather than accepting it and throwing `NullReferenceException` from `Create`.
- `Oids`' cached `Oid` properties no longer risk handing two different instances to callers racing on first access.
- `CertificateBuilder.CreateCertificateSigningRequest` ignores any `Issuer` on the builder, rather than writing that issuer's Authority Key Identifier into a request nothing has agreed to sign yet.
- `CertificateBuilder` no longer throws when an Authority Key Identifier extension is supplied alongside an `Issuer`.
- A certificate issued under a certificate authority that carries no Subject Key Identifier names that authority by a key identifier derived from its public key, instead of carrying an empty sequence.
- `CertificateBuilder`, `X500NameBuilder` and `GeneralNameListBuilder` compare by value, so two identically-configured instances are equal and share a hash code, where their immutable-collection fields previously compared by reference. `CertificateBuilder` compares a key by its public `SubjectPublicKeyInfo`.
- `CertificateBuilder.SetPublicKey`, and so `UseCertificateSigningRequest`, reports the supplied key's own length and curve in `KeyAlgorithm` instead of its family's default, which described every RSA key as RSA-4096 and every elliptic-curve key as nistP256.
- `KeyAlgorithm` equality no longer compares `Name`, which for an elliptic curve carries whichever friendly name the curve was built with and so made one curve unequal to itself.

## [0.22.0] - 2026-09-01

### Added

- `CertificateDirectorySource` reads `.pkcs12` files.
- `AsPkcs7Pem()` writes a PKCS#7 bundle as a `PKCS7` PEM block.

### Fixed

- `CertificateDirectorySource` reads a certificate file by its contents rather than its extension.

## [0.21.0] - 2026-08-30

### Added

- `CertificateFilter` and `CertificateFinderPredicate`, holding each predicate as both an expression tree and a compiled delegate.
- `CertificateCollectionSource`, a source over a caller-supplied certificate collection.
- `CertificateFinder.Filter`.
- `CertificateFinder.Where(Expression<Func<CertificateFinderResult, bool>>)`, which hands the predicate to every source.
- `CertificateFinder.Any`, `All`, `First`, `FirstOrDefault`, `Last`, `LastOrDefault`, `Single`, `SingleOrDefault` and `Count` overloads taking a predicate.
- `CertificateFinder.AddSource` and `AddSources`.
- `CertificateFinder.RemoveSource` and `RemoveSources`, the latter taking either sources or a predicate.
- `CertificateDirectorySource.OnLoadFailure`, reporting each path the source skipped and why.
- `CertificateDirectorySource.SearchPattern` and a `searchPattern` parameter on `CertificateFinder.AddDirectory` and `AddDirectories`, filtering by file name before a file is read.
- `CertificateDirectorySource.Password` and a `password` parameter on `CertificateFinder.AddDirectory` and `AddDirectories`, for reading password-protected PKCS#12 files.
- `CertificateFinderResult.Location`.
- `CertificateFinder.AsAsyncEnumerable`, searching asynchronously with a `CancellationToken`.
- `CertificateFinder.AnyAsync`, `AllAsync`, `FirstAsync`, `FirstOrDefaultAsync`, `LastAsync`, `LastOrDefaultAsync`, `SingleAsync`, `SingleOrDefaultAsync` and `CountAsync`.
- `CertificateDirectorySource` reads files asynchronously when searched through `AsAsyncEnumerable`.
- `CertificateBatch`, the group of certificates a source hands to the finder in one go.
- `CertificateSigningRequest.FromDer` and `FromPem`, parsing an existing PKCS#10 request.
- `CertificateSigningRequest.RawDataMemory`.
- `SignatureAlgorithm.SHA3_256RSA`, `SHA3_384RSA`, `SHA3_512RSA`, `SHA3_256ECDSA`, `SHA3_384ECDSA`, `SHA3_512ECDSA`, `SHA384DSA` and `SHA512DSA`.
- `Oids.RsaPkcs1Sha224`, `Sha224`, `ECDsaWithSha224`, `DsaWithSha224`, `X448`, `Ed25519` and `Ed448`.

### Changed

- **Breaking:** `AbstractCertificateSource` declares the source contract: `Kind`, `Enumerate`, `EnumerateDescending`, `Find`, `FindDescending`, `FindLast`, `Release` and their `Async` forms.
- **Breaking:** `CertificateFinder` implements `IEnumerable<CertificateFinderResult>` instead of `IQueryable<CertificateFinderResult>`; `ElementType`, `Expression` and `Provider` are gone.
- **Breaking:** `CertificateFinderResult.Store`, `.Directory` and `.CustomSource` are replaced by `.Source`.
- **Breaking:** `CertificateFinder.Sources` is now a public `ImmutableList<AbstractCertificateSource>`.
- **Breaking:** `CertificateStore` and `CertificateDirectory` are renamed to `CertificateStoreSource` and `CertificateDirectorySource`, both sealed and derived from `AbstractCertificateSource`. `CertificateDirectorySource` gains `Recurse` and `FileSystem`.
- **Breaking:** `CertificateFinder.AddCustomSource` is replaced by `AddCertificates`, taking `IEnumerable<X509Certificate2>` rather than `IEnumerable<CertificateFinderResult>`.
- **Breaking:** `CertificateFinder.AddCustomSources` is removed in favour of `AddCertificates`.
- **Breaking:** `CertificateFinder.AddStores` takes `params IEnumerable<T>` in place of its `params T[]` and `IEnumerable<T>` overload pairs.
- **Breaking:** 14 `Oids` members are now properties rather than public mutable fields.
- **Breaking:** `CertificateSigningRequest.GetRawData()` is removed in favour of `RawDataMemory`.
- **Breaking:** `CertificateSigningRequest.RawData` returns a copy and can no longer be set.
- **Breaking:** `CertificateSigningRequest.CertificateRequest` and `SignatureGenerator` can no longer be set, and `SignatureGenerator` is nullable.

### Fixed

- `CertificateExportBuilder.ToString()` redacts the export password.
- `CertificateFinder` disposes the certificates a source loaded and then discarded, including matches a search stopped short of returning. Certificates supplied by the caller are never disposed.
- A directory that does not exist yields no results instead of throwing `DirectoryNotFoundException` part-way through the search.
- A directory search skips a directory or subdirectory it cannot read instead of abandoning the scan.
- A `.pem` or `.ca-bundle` file yields every certificate it holds, not only the first.
- A `.pfx` or `.p12` file yields every certificate it holds, not only one chosen by export order.

## [0.20.1] - 2026-08-27

### Fixed

- An ML-KEM certificate asserts `keyEncipherment` and nothing else, as per RFC 9935 s5, for every `CertificateUsage`.
- `CertificateUsage.SMime` no longer asserts `nonRepudiation` on a key that cannot sign; an ECDH certificate carries `keyAgreement` alone.

## [0.20.0] - 2026-08-24

### Removed

- `CertificateExportBuilder.WithChain(...)`, deprecated since 0.16.0. Use `AddChain(...)`.
- `CertificateExportBuilder.WithPrivateKeys()`, deprecated since 0.17.0. Use `WithAllPrivateKeys()`.
- `X509Certificate2.IsValidAt(DateTime)`, deprecated since 0.15.0. Use the `DateTimeOffset` overload.

### Fixed

- `CertificateFinder` reads DER-encoded certificates (`.crt`, `.cer`, `.der`, `.ca-bundle`) through the `IFileSystem` it was given rather than the real disk.
- `CertificateFinder` no longer returns a certificate once per time its store or directory was added.
- `IsIssuedBy(issuer, verifySignature: true)` and `IsSelfSigned(true)` verify a DSA-signed certificate rather than throwing on Windows and failing elsewhere.

## [0.19.0] - 2026-08-24

### Added

- SHA-3 and SHAKE hash OIDs, with the matching `RsaPkcs1Sha3_*` and `ECDsaWithSha3_*` signature OIDs.
- HashML-DSA and HashSLH-DSA prehash signature OIDs, and the twelve composite ML-KEM OIDs.
- 28 further X.500 attribute type OIDs, `brainpoolP256r1`, `brainpoolP384r1`, `X25519`, and the Microsoft PKCS#12 attribute OIDs.

### Changed

- **Breaking:** `Oids.MacAddressPurpose` is renamed to `Oids.MacAddress`, with no deprecation cycle.
- **Breaking:** the post-quantum members of `KeyAlgorithmFamily` are `[Experimental("FLUENTCERT001")]`.

### Fixed

- `KeyAlgorithm.IsSupported` resolves Composite ML-DSA certificate signing per parameter set rather than applying one set's result to all eighteen.
- `KeyAlgorithm.ECDsa` and `ECDiffieHellman` reject a named curve carrying no OID with an `ArgumentException` naming the parameter, rather than throwing `NullReferenceException`.
- `KeyAlgorithm` equality no longer conflates a named curve identified by an OID value with one whose friendly name is that same string.
- `KeyAlgorithm` equality and hashing include `Oid`.

## [0.18.0] - 2026-08-22

### Added

- `net10.0` target framework for all packages.
- ML-DSA (FIPS 204) support: `KeyAlgorithm.MLDsa44` / `MLDsa65` / `MLDsa87`, marked `[Experimental("FLUENTCERT001")]`. Requires net10.0 at runtime.
- `CertificateKey`, a key abstraction spanning classical and post-quantum keys, returned by `X509Certificate2.GetPrivateKey()`.
- `KeyAlgorithmFamily` enum, and `KeyAlgorithm.Default(KeyAlgorithmFamily)`.
- `KeyAlgorithm.IsSupported`, reporting whether the algorithm can be used on the current runtime and platform.
- `SignatureAlgorithm.MLDsa44` / `MLDsa65` / `MLDsa87`, resolved by `SignatureAlgorithm.FromOid`.
- SLH-DSA (FIPS 205) support: all twelve `KeyAlgorithm.SlhDsa*` parameter sets. Unavailable on Windows, where `KeyAlgorithm.IsSupported` reports `false`.
- Composite ML-DSA support: all eighteen `KeyAlgorithm.MLDsa*With*` parameter sets. `IsSupported` reports `false` for every one of them on .NET 10.
- `KeyAlgorithm.PostQuantumAlgorithms`, listing every post-quantum parameter set the library knows.
- `SignatureAlgorithm.ForPostQuantum(KeyAlgorithm)`, and `FromOid` now resolves every post-quantum signature OID.
- ML-KEM (FIPS 203) key-encapsulation certificates: `KeyAlgorithm.MLKem512` / `MLKem768` / `MLKem1024`. Unavailable on Windows, where `IsSupported` reports `false`.

### Changed

- **Breaking:** `KeyAlgorithm` is now a record carrying its own key length, curve or parameter set, replacing the enum. Use `KeyAlgorithm.RSA(4096)`, `KeyAlgorithm.ECDsa(curve)` or `KeyAlgorithm.MLDsa65`. Defaults are unchanged: RSA 4096, DSA 1024, EC nistP256.
- **Breaking:** `X509Certificate2.GetPrivateKey()` returns `CertificateKey` instead of `AsymmetricAlgorithm`. Reach a classical key through `CertificateKey.AsAsymmetricAlgorithm`.
- **Breaking:** `SignatureAlgorithm.KeyAlgorithm` is replaced by `SignatureAlgorithm.Family`, and `SignatureAlgorithm.HashAlgorithm` is now nullable.
- `X509Certificate2.CanSign()` returns `true` for an ML-DSA certificate holding a usable key.

### Removed

- **Breaking:** `CertificateBuilder.KeyLength` and `ECCurve`, with `SetKeyLength(...)` and `SetECCurve(...)`, removed without a deprecation release. Both are now part of `KeyAlgorithm`.

## [0.17.0] - 2026-08-21

### Added

- `X509ChainBuilder`, a fluent chain builder started by `cert.BuildChain()`: `TrustRoot`, `AddCertificates`, `AllowInvalidTime`, `WithPolicy`, `Create()` and `Export()`.
- `ChainResult`, the disposable result of `X509ChainBuilder.Create()`: `Verified`, `Chain`, `ChainStatus`, `EnsureVerified()` and `Export()`.
- `CertificateExportBuilder.WithAllPrivateKeys()`, replacing `WithPrivateKeys()`.
- `X509Certificate2.CanSign()`, reporting whether the private key is usable for signing rather than merely associated.

### Changed

- **Breaking:** `CertificateExportBuilder.Keys` and `X509Chain.ToCollection(ExportKeys)` default to `ExportKeys.None` instead of `ExportKeys.All`. Call `WithPrivateKey()` for the anchor's key or `WithAllPrivateKeys()` for every key held.
- `X509Certificate2.GetPrivateKey()` throws `CryptographicException` rather than a bare `Exception` when the key cannot be resolved.

### Deprecated

- `CertificateExportBuilder.WithPrivateKeys()`, renamed to `WithAllPrivateKeys()`. The old name forwards to the new one.

### Removed

- **Breaking:** the `BuildChain(IEnumerable<X509Certificate2>?, bool)` and `BuildChain(Action<X509ChainPolicy>)` overloads returning `(bool Verified, X509Chain Chain)`. Use `BuildChain()` with `TrustRoot`/`AddCertificates`/`WithPolicy` and `Create()` instead.

## [0.16.0] - 2026-08-21

### Added

- `CertificateExportBuilder.WithoutPassword()`, clearing both password kinds.
- `CertificateExportBuilder.Anchor`, naming the certificate that `ExportKeys.Primary` and `AsCert()` target. Set by `cert.Export()` and `chain.Export()`.
- `CertificateExportBuilder.AddCertificates(...)`, appending certificates without declaring them a chain.
- `AddChain` and `AddCertificates` take `params IEnumerable<X509Certificate2>`.

### Changed

- **Breaking:** `ExportKeys.Leaf` is renamed to `ExportKeys.Primary`.
- **Breaking:** Export orders a chain's certificates leaf-first instead of root-first in PKCS#12 and PKCS#7 output. PEM block order is unchanged.
- **Breaking:** `AddChain(...)` sorts its argument leaf-first and appends it as a block. `AddCertificates(...)`, `collection.Export()` and the `IEnumerable` overload are never reordered.
- **Breaking:** `X509Chain.ToEnumerable()` and `ToCollection()` now return the chain leaf first, matching `X509Chain.ChainElements`.
- **Breaking:** `ExportKeys.Primary` and `AsCert()` throw `InvalidOperationException` when no `Anchor` names a certificate and the export holds more than one. Only `cert.Export()` and `chain.Export()` set an anchor.
- `ExportKeys.Primary` and `AsCert()` follow the builder's `Anchor` rather than list position.
- Exporting throws `ArgumentException` when the `Anchor` is not among the certificates being exported.
- `FilterPrivateKeys(ExportKeys.Primary)` keeps the first certificate's private key instead of the last.

### Deprecated

- `CertificateExportBuilder.WithChain(...)`, renamed to `AddChain(...)`. The old name forwards to the new one.

### Fixed

- Each `CertificateExportBuilder.WithPassword` overload clears the other kind of password, so the last call wins.
- `AsCert()` now exports a chain's leaf certificate instead of its root.
- The `ExportKeys` enum's XML summary described ECDsa instead of the enum.

## [0.15.0] - 2026-08-20

### Added

- `IsValidAt(DateTimeOffset)` on `X509Certificate2`.
- `CertificateBuilder.SetValidity(TimeSpan)` and `SetValidity(DateTimeOffset, TimeSpan)`.
- `CertificateUsage.OcspSigning` and `CertificateUsage.TimeStamping`.
- `CertificateBuilder.SetSignatureGenerator` and `SetPublicKey`, for keys held in an HSM, TPM or KMS.
- `BuildChain(Action<X509ChainPolicy>)` overload on `X509Certificate2`.
- `CertificateBuilder.SetECCurve(ECCurve)`.
- `KeyAlgorithm.ECDiffieHellman`, for key agreement certificates. These assert `keyAgreement`
  instead of `digitalSignature`, and must be issued by a CA.

### Changed

- Generated ECDsa keys now default to nistP256 instead of the platform's choice.
- `CertificateUsage.CodeSign` no longer adds the `timeStamping` and `lifetimeSigning` EKUs.
- `keyEncipherment` is now set only on RSA certificates. Affects `CertificateUsage.Server` and `SMime`.
- `GeneralNameListBuilder` validates DNS names, email addresses and IP addresses as they are added.
- Setting `SetECCurve` with a non-ECDsa `KeyAlgorithm` is now rejected by `Validate` instead of ignored.
- `KeyAlgorithm.DSA` now carries guidance on its `[Obsolete]` attribute.

### Deprecated

- `IsValidAt(DateTime)`. Use the `DateTimeOffset` overload.

### Removed

- The deprecated `ExportAs*`, `ToPemString` and `ToBase64String` methods on certificates, collections
  and chains. Use `Export()`.
- `VerifyChain`. Use `BuildChain` and read `Verified`.

### Fixed

- Export orders a certificate chain root-first however it was assembled, and keeps the leaf's private
  key rather than the issuer's.
- PEM export no longer copies a `SecureString` password into a managed string it cannot erase.
- PEM export ignored a `SecureString` password and wrote the private key unencrypted.
- An ECDH certificate can no longer be self-signed, nor an ECDH CSR created, via
  `SetSignatureGenerator`.
- Keys and certificates extracted internally were never disposed.
- PEM and PKCS#12 export leaked a certificate per stripped private key.
- `CertificateFinder` skipped PKCS#12 files (`.pfx`, `.p12`) on .NET 9 and later.
- `CertificateFinder` ignored certificate file extensions that were not lowercase.

## [0.14.0] - 2026-08-19

### Added

- Fluent certificate export API: `Export()` on `X509Certificate2`, `X509Certificate2Collection`,
  `X509Chain` and `IEnumerable<X509Certificate2>` returns a `CertificateExportBuilder`, configured
  with `With*`, given a format with `As*`, and terminated with `To*`.

### Deprecated

- The legacy `ExportAs*`, `ToPemString` and `ToBase64String` export extension methods, each with a
  message naming its `Export()` replacement.
- `KeyAlgorithm.DSA`, with no replacement.

### Removed

- The `FluentCertificates.Builder.BouncyCastle` project. It was never published; the two conversion
  helpers it provided now live in the Builder test project.

## [0.13.0] - 2025-06-04

### Added

- `VerifyChain` extension method on `X509Certificate2`.
- `CertificateBuilder.SetSerialNumberGenerator`, for supplying a custom serial number generator.

### Changed

- `CertificateBuilder.Extensions` and `SubjectAlternativeNames` now return interfaces rather than
  concrete collection types.
- Certificate chain building and validity check signatures clarified.

## [0.12.0] - 2025-06-03

### Added

- `CertificateFinder` can recurse into subdirectories, and accepts custom certificate sources for
  searching stores other than the file system or an `X509Store`.
- File system access in `CertificateFinder` is abstracted, making it mockable in tests.

### Changed

- `CertificateFinder.Stores` renamed to `Sources`, and `ClearStores` to `ClearSources`.
- Migrated away from deprecated .NET cryptography APIs.

### Removed

- `CertificateFinder.SetStore` methods, made redundant by `ClearSources` plus `AddStore`.

## [0.11.0] - 2025-05-29

### Added

- `GeneralNameListBuilder`, which converts implicitly to `ImmutableList<GeneralName>`.
- `Oids` is now public.

### Changed

- `CertificateBuilder.SetDnsNames` and `SetEmail` replaced by `SetSubjectAlternativeNames`, and the
  `DnsNames` and `Email` properties by `SubjectAlternativeNames`.
- General name handling generalised across the library.

### Removed

- `GeneralSubtreeBuilder`, `GeneralSubtree` and `GeneralNameConstraint`, superseded by
  `GeneralNameListBuilder`.

### Fixed

- Subject Alternative Name handling, and `X509NameConstraintExtension` after the general name
  changes.

## [0.10.1] - 2024-11-29

### Fixed

- Multi-targeting issues in the published packages.

## [0.10.0] - 2024-11-28

### Added

- .NET 8 target.
- A range of `Get` methods on `X500NameBuilder`.
- `CertificateBuilder.SetKeyStorageFlags`.
- Experimental `X509NameConstraintExtension`.

### Changed

- `CertificateFinder` overhauled, including breaking changes.

### Removed

- Support for target frameworks older than .NET 8.

## [0.9.1] - 2023-08-11

### Removed

- `FluentCertificates.Builder`'s dependency on Portable.BouncyCastle.

## [0.9.0] - 2023-08-10

### Added

- `CertificateFinder` can include file system directories in a search.
- String encoding types can be specified when building X.500 names.
- An internal `Oids` class, and a polyfill of .NET 7's `X500DistinguishedNameBuilder`.
- XML documentation is now included in the NuGet packages.

### Changed

- `X500NameBuilder.Attributes` renamed to `RelativeDistinguishedNames`, and `Equivalent` renamed to
  `EquivalentTo`.
- `X500NameBuilder` no longer exposes BouncyCastle types, and several operator overloads were
  removed.

### Removed

- Support for .NET 5 and .NET Core 3.1.

### Fixed

- `X500NameBuilder.EquivalentTo` compared raw encoded data when `orderMatters` was true; it now
  compares the individual RDN values regardless of how they were encoded.

## [0.8.0] - 2022-07-07

### Added

- `CertificateSigningRequest` class, and the ability to create a CSR directly from
  `CertificateBuilder`.

### Changed

- All `Build` methods renamed to `Create`.

## [0.7.1] - 2022-06-24

### Fixed

- The padding mode is now detected when verifying RSA certificate signatures.

## [0.7.0] - 2022-06-24

### Changed

- Private and public key handling reworked, removing further BouncyCastle dependencies.

## [0.6.0] - 2022-06-23

### Added

- Basic support for encrypting private keys exported to PEM. The encryption options are not yet
  configurable.
- `GetTbsData` and `GetSignatureData` extension methods on `X509Certificate2`.
- A `verifySignature` parameter on `IsIssuedBy` and `IsSelfSigned`.

### Changed

- Certificate signatures are verified without relying on BouncyCastle.
- Trailing newline characters removed from PEM exports, to match the .NET 7 export methods.

### Removed

- The `X509Certificate2.VerifyIssuer` extension method, replaced by `IsIssuedBy` with
  `verifySignature`.

### Fixed

- The PEM password was passed to the wrong method during export.

## [0.5.4] - 2022-06-20

### Fixed

- Certificate collection order when exporting to PEM.

## [0.5.3] - 2022-06-20

### Fixed

- Private keys are now written before certificates when exporting to PEM.
- `X509Chain.ToEnumerable()` and `ToCollection()` return the chain leaf last.
- Certificate chain building on .NET Standard 2.1.

## [0.5.2] - 2022-06-18

### Fixed

- A potential resource leak: keys are now created from their parameters only when needed, and
  disposed immediately.

## [0.5.1] - 2022-06-17

### Changed

- Documentation updates.

## [0.5.0] - 2022-06-17

### Added

- Overloads for exporting to PKCS#12 and PKCS#7 via a `BinaryWriter`, and `ExportAsPem` overloads
  taking a `TextWriter`.
- Extension methods for exporting keys to PEM.
- Constructor overloads on `X500NameBuilder` for an `X500DistinguishedName`, a BouncyCastle
  `X509Name`, or a string, plus further `CertificateBuilder.SetSubject` overloads.

### Changed

- `X509NameBuilder` renamed to `X500NameBuilder`, and its attribute collection now holds `Oid`
  instances instead of BouncyCastle `DerObjectIdentifier` instances.
- PEM files and strings are written without BouncyCastle.

### Removed

- All static factory methods named `Create`, replaced by constructor overloads.

## [0.4.1] - 2022-06-10

### Added

- Support for signing a certificate whose key algorithm differs from the issuer's.
- Partial support for DSA certificates, on .NET 6 and later.
- `CertificateBuilder.GenerateKeyPair()`.
- README included in the NuGet packages.

## [0.4.0] - 2022-06-02

### Added

- Basic support for ECDsa keys.

## [0.3.2] - 2022-05-31

### Changed

- CI version stamping.

## [0.3.1] - 2022-05-30

### Added

- `FluentCertificates.Finder` targets netstandard2.0, so it can be used from .NET Framework
  projects.

## [0.3.0] - 2022-05-30

### Added

- Split into `FluentCertificates.Builder` and `FluentCertificates.Finder`, with `FluentCertificates`
  as a meta-package pulling in both.
- Certificate signing request support, including extension methods for exporting a
  `CertificateRequest` to a PEM string or file.
- Extension methods for S/MIME certificates.
- `IsValidNow`, `IsValid(DateTime)`, `IsSelfSigned`, `IsIssuedBy` and `VerifyIssuer`
  extension methods on `X509Certificate2`.
- Options for selecting the hash algorithm and RSA signature padding.
- Methods for customising and overriding certificate extensions, and for supplying an existing key
  pair for renewal scenarios.

### Changed

- X.509 extension handling uses the native .NET `X509Extension` class rather than the BouncyCastle
  equivalent, with extension methods for converting between the two.
- Creating a certificate signing request requires a key pair supplied through
  `SetKeyPair(AsymmetricAlgorithm?)`.

### Fixed

- `FriendlyName` was lost on newly generated certificates.

## [0.2.0] - 2022-05-12

### Added

- `X509NameBuilder` gains `Add`, `Set`, `Remove`, `AddOrganizationalUnit(s)`,
  `SetOrganizationalUnits`, `AddDomainComponent(s)` and `SetDomainComponents`, converts implicitly
  to `string`, and exposes an immutable attribute collection.

### Changed

- `CertificateBuilder.Subject` and `Usage` now have defaults and are optional.
- `X509NameBuilder` uses the immutable builder pattern.
- Default key length reduced to 2048 bits.

### Fixed

- Certificate creation on .NET Core 3.1 running on Linux.

## [0.1.0] - 2022-05-06

### Added

- Initial release: `CertificateBuilder`, `X509NameBuilder`, certificate finding, and PEM export
  including `X509Chain.ToPemString()`. Targets .NET Standard 2.1, .NET 5 and .NET 6.

[Unreleased]: https://github.com/lethek/FluentCertificates/compare/v0.30.0...HEAD
[0.30.0]: https://github.com/lethek/FluentCertificates/compare/v0.29.0...v0.30.0
[0.29.0]: https://github.com/lethek/FluentCertificates/compare/v0.28.0...v0.29.0
[0.28.0]: https://github.com/lethek/FluentCertificates/compare/v0.27.0...v0.28.0
[0.27.0]: https://github.com/lethek/FluentCertificates/compare/v0.26.0...v0.27.0
[0.26.0]: https://github.com/lethek/FluentCertificates/compare/v0.25.0...v0.26.0
[0.25.0]: https://github.com/lethek/FluentCertificates/compare/v0.24.0...v0.25.0
[0.24.0]: https://github.com/lethek/FluentCertificates/compare/v0.23.0...v0.24.0
[0.23.0]: https://github.com/lethek/FluentCertificates/compare/v0.22.0...v0.23.0
[0.22.0]: https://github.com/lethek/FluentCertificates/compare/v0.21.0...v0.22.0
[0.21.0]: https://github.com/lethek/FluentCertificates/compare/v0.20.1...v0.21.0
[0.20.1]: https://github.com/lethek/FluentCertificates/compare/v0.20.0...v0.20.1
[0.20.0]: https://github.com/lethek/FluentCertificates/compare/v0.19.0...v0.20.0
[0.19.0]: https://github.com/lethek/FluentCertificates/compare/v0.18.0...v0.19.0
[0.18.0]: https://github.com/lethek/FluentCertificates/compare/v0.17.0...v0.18.0
[0.17.0]: https://github.com/lethek/FluentCertificates/compare/v0.16.0...v0.17.0
[0.16.0]: https://github.com/lethek/FluentCertificates/compare/v0.15.0...v0.16.0
[0.15.0]: https://github.com/lethek/FluentCertificates/compare/v0.14.0...v0.15.0
[0.14.0]: https://github.com/lethek/FluentCertificates/compare/v0.13.0...v0.14.0
[0.13.0]: https://github.com/lethek/FluentCertificates/compare/v0.12.0...v0.13.0
[0.12.0]: https://github.com/lethek/FluentCertificates/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/lethek/FluentCertificates/compare/v0.10.1...v0.11.0
[0.10.1]: https://github.com/lethek/FluentCertificates/compare/v0.10.0...v0.10.1
[0.10.0]: https://github.com/lethek/FluentCertificates/compare/v0.9.1...v0.10.0
[0.9.1]: https://github.com/lethek/FluentCertificates/compare/v0.9.0...v0.9.1
[0.9.0]: https://github.com/lethek/FluentCertificates/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/lethek/FluentCertificates/compare/v0.7.1...v0.8.0
[0.7.1]: https://github.com/lethek/FluentCertificates/compare/v0.7.0...v0.7.1
[0.7.0]: https://github.com/lethek/FluentCertificates/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/lethek/FluentCertificates/compare/v0.5.4...v0.6.0
[0.5.4]: https://github.com/lethek/FluentCertificates/compare/v0.5.3...v0.5.4
[0.5.3]: https://github.com/lethek/FluentCertificates/compare/v0.5.2...v0.5.3
[0.5.2]: https://github.com/lethek/FluentCertificates/compare/v0.5.1...v0.5.2
[0.5.1]: https://github.com/lethek/FluentCertificates/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/lethek/FluentCertificates/compare/v0.4.1...v0.5.0
[0.4.1]: https://github.com/lethek/FluentCertificates/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/lethek/FluentCertificates/compare/v0.3.2...v0.4.0
[0.3.2]: https://github.com/lethek/FluentCertificates/compare/v0.3.1...v0.3.2
[0.3.1]: https://github.com/lethek/FluentCertificates/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/lethek/FluentCertificates/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/lethek/FluentCertificates/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/lethek/FluentCertificates/releases/tag/v0.1.0
