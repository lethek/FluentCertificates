using System.Buffers.Binary;
using System.Collections.Immutable;
using System.Security.Cryptography;
using System.Text;


namespace FluentCertificates;

/// <summary>
/// Builds OpenSSH user and host certificates, as specified in OpenSSH's <c>PROTOCOL.certkeys</c>, signed by a
/// certificate authority key the caller supplies.
/// </summary>
/// <remarks>
/// <para>
/// The builder encodes what the caller describes and nothing more: it adds no extensions of its own, unlike
/// <c>ssh-keygen</c>, which grants all five <c>permit-*</c> extensions unless told otherwise. Principals,
/// validity, critical options and extensions are the caller's policy, and the builder does not judge them.
/// It does not, for instance, refuse a host certificate carrying <c>force-command</c> or a user-only
/// extension; OpenSSH ignores those there.
/// </para>
/// <para>
/// Critical options and extensions are written sorted by name with no name repeated, as
/// <c>PROTOCOL.certkeys</c> requires, whatever order they were added in.
/// </para>
/// </remarks>
public record SshCertificateBuilder
{
    /// <summary>Gets whether the certificate is for a user or a host. Defaults to <see cref="SshCertificateType.User"/>.</summary>
    public SshCertificateType CertificateType { get; init; } = SshCertificateType.User;

    /// <summary>Gets the key ID, a free-form label OpenSSH writes to its logs. Defaults to empty.</summary>
    public string KeyId { get; init; } = "";

    /// <summary>
    /// Gets the serial number, or <see langword="null"/> to draw a random one for each certificate created.
    /// </summary>
    public ulong? Serial { get; init; }

    /// <summary>
    /// Gets the principals the certificate is valid for: user names in a user certificate, host names in a
    /// host certificate.
    /// </summary>
    /// <remarks>
    /// An empty list is a hazard, not a restriction. <c>PROTOCOL.certkeys</c> defines an empty list to mean the
    /// certificate is valid for any principal of its type, so a host certificate with no principals is
    /// accepted for every host name its CA is trusted for. Name the principals unless that is intended.
    /// </remarks>
    public ImmutableList<string> Principals { get; init; } = [];

    /// <summary>
    /// Gets the start of the validity period, or <see langword="null"/> for a certificate valid from the
    /// beginning of time. Defaults to an hour before the builder was created. Encoded to whole seconds.
    /// </summary>
    public DateTimeOffset? NotBefore { get; init; } = DateTimeOffset.UtcNow.AddHours(-1);

    /// <summary>
    /// Gets the end of the validity period, or <see langword="null"/> for a certificate that never expires.
    /// Defaults to an hour after the builder was created. Encoded to whole seconds.
    /// </summary>
    public DateTimeOffset? NotAfter { get; init; } = DateTimeOffset.UtcNow.AddHours(1);

    /// <summary>
    /// Gets the critical options by name. A <see langword="null"/> value is a flag; any other value is written
    /// as an SSH string within the option's data, as <c>ssh-keygen</c> writes one.
    /// </summary>
    public IReadOnlyDictionary<string, string?> CriticalOptions => _criticalOptions;

    /// <summary>Gets the extensions by name, valued as in <see cref="CriticalOptions"/>. Defaults to none.</summary>
    public IReadOnlyDictionary<string, string?> Extensions => _extensions;

    /// <summary>
    /// Gets the subject public key the certificate is for, or <see langword="null"/> to generate a key pair
    /// when the certificate is created.
    /// </summary>
    public SshPublicKey? PublicKey { get; init; }

    /// <summary>
    /// Gets the algorithm of the key pair generated when no <see cref="PublicKey"/> is set, or
    /// <see langword="null"/> for Ed25519, OpenSSH's default.
    /// </summary>
    public KeyAlgorithm? KeyAlgorithm { get; init; }

    /// <summary>
    /// Gets the hash an RSA certificate authority signs with, or <see langword="null"/> for SHA-512
    /// (<c>rsa-sha2-512</c>).
    /// </summary>
    public HashAlgorithmName? RsaHashAlgorithm { get; init; }

    /// <summary>Gets the public key of the certificate authority, or <see langword="null"/> if none is set.</summary>
    public SshPublicKey? CertificateAuthority => CaKey?.PublicKey;


    /// <summary>Sets whether the certificate is for a user or a host.</summary>
    /// <param name="type">The certificate type.</param>
    /// <returns>A new instance of <see cref="SshCertificateBuilder"/> with the specified type.</returns>
    public SshCertificateBuilder SetCertificateType(SshCertificateType type)
        => this with { CertificateType = type };


    /// <summary>Sets the key ID, a free-form label OpenSSH writes to its logs when the certificate is used.</summary>
    /// <param name="keyId">The key ID.</param>
    /// <returns>A new instance of <see cref="SshCertificateBuilder"/> with the specified key ID.</returns>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="keyId"/> is <see langword="null"/>.</exception>
    public SshCertificateBuilder SetKeyId(string keyId)
    {
        ArgumentNullException.ThrowIfNull(keyId);
        return this with { KeyId = keyId };
    }


    /// <summary>Sets the serial number, in place of a random one.</summary>
    /// <param name="serial">The serial number.</param>
    /// <returns>A new instance of <see cref="SshCertificateBuilder"/> with the specified serial number.</returns>
    public SshCertificateBuilder SetSerial(ulong serial)
        => this with { Serial = serial };


    /// <summary>Adds a principal. See <see cref="Principals"/> for what an empty list means.</summary>
    /// <param name="principal">A user name for a user certificate, or a host name for a host certificate.</param>
    /// <returns>A new instance of <see cref="SshCertificateBuilder"/> with the principal added.</returns>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="principal"/> is <see langword="null"/>.</exception>
    public SshCertificateBuilder AddPrincipal(string principal)
    {
        ArgumentNullException.ThrowIfNull(principal);
        return this with { Principals = Principals.Add(principal) };
    }


    /// <summary>Adds principals, in order. See <see cref="Principals"/> for what an empty list means.</summary>
    /// <param name="principals">User names for a user certificate, or host names for a host certificate.</param>
    /// <returns>A new instance of <see cref="SshCertificateBuilder"/> with the principals added.</returns>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="principals"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">Thrown when <paramref name="principals"/> holds a <see langword="null"/>.</exception>
    public SshCertificateBuilder AddPrincipals(params IEnumerable<string> principals)
    {
        ArgumentNullException.ThrowIfNull(principals);
        return this with { Principals = Principals.AddRange(principals.Select(principal => EnsureNotNull(principal, nameof(principals)))) };
    }


    /// <summary>Sets the start of the validity period.</summary>
    /// <param name="notBefore">The first moment the certificate is valid, truncated to whole seconds.</param>
    /// <returns>A new instance of <see cref="SshCertificateBuilder"/> with the specified start.</returns>
    /// <exception cref="ArgumentOutOfRangeException">Thrown when <paramref name="notBefore"/> is before the Unix epoch.</exception>
    public SshCertificateBuilder SetNotBefore(DateTimeOffset notBefore)
        => this with { NotBefore = EnsureNotBeforeEpoch(notBefore, nameof(notBefore)) };


    /// <summary>Sets the end of the validity period.</summary>
    /// <param name="notAfter">The moment the certificate stops being valid, truncated to whole seconds.</param>
    /// <returns>A new instance of <see cref="SshCertificateBuilder"/> with the specified end.</returns>
    /// <exception cref="ArgumentOutOfRangeException">Thrown when <paramref name="notAfter"/> is before the Unix epoch.</exception>
    public SshCertificateBuilder SetNotAfter(DateTimeOffset notAfter)
        => this with { NotAfter = EnsureNotBeforeEpoch(notAfter, nameof(notAfter)) };


    /// <summary>Sets a validity period that starts now and lasts <paramref name="duration"/>.</summary>
    /// <param name="duration">How long the certificate is valid for.</param>
    /// <returns>A new instance of <see cref="SshCertificateBuilder"/> with the specified validity.</returns>
    /// <exception cref="ArgumentOutOfRangeException">Thrown when <paramref name="duration"/> is not positive.</exception>
    public SshCertificateBuilder SetValidity(TimeSpan duration)
        => SetValidity(DateTimeOffset.UtcNow, duration);


    /// <summary>Sets a validity period that starts at <paramref name="from"/> and lasts <paramref name="duration"/>.</summary>
    /// <param name="from">The first moment the certificate is valid.</param>
    /// <param name="duration">How long the certificate is valid for.</param>
    /// <returns>A new instance of <see cref="SshCertificateBuilder"/> with the specified validity.</returns>
    /// <exception cref="ArgumentOutOfRangeException">
    /// Thrown when <paramref name="duration"/> is not positive or <paramref name="from"/> is before the Unix epoch.
    /// </exception>
    public SshCertificateBuilder SetValidity(DateTimeOffset from, TimeSpan duration)
    {
        if (duration <= TimeSpan.Zero) {
            throw new ArgumentOutOfRangeException(nameof(duration), duration, "The validity period must be positive");
        }

        return SetNotBefore(from).SetNotAfter(from + duration);
    }


    /// <summary>
    /// Makes the certificate valid from the beginning of time and never expire, as <c>ssh-keygen -V
    /// always:forever</c> does. A later <see cref="SetNotBefore"/> or <see cref="SetNotAfter"/> bounds one end.
    /// </summary>
    /// <returns>A new instance of <see cref="SshCertificateBuilder"/> with unbounded validity.</returns>
    public SshCertificateBuilder SetValidForever()
        => this with { NotBefore = null, NotAfter = null };


    /// <summary>
    /// Sets the <c>force-command</c> critical option, replacing any earlier value, including one given to
    /// <see cref="AddCriticalOption"/>. <c>sshd</c> runs
    /// <paramref name="command"/> in place of whatever the user asks for. It has no effect in a host certificate.
    /// </summary>
    /// <param name="command">The command line to run.</param>
    /// <returns>A new instance of <see cref="SshCertificateBuilder"/> with the specified forced command.</returns>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="command"/> is <see langword="null"/>.</exception>
    public SshCertificateBuilder SetForceCommand(string command)
    {
        ArgumentNullException.ThrowIfNull(command);
        return this with { _criticalOptions = _criticalOptions.SetItem(SshCriticalOptions.ForceCommand, command) };
    }


    /// <summary>
    /// Sets the <c>source-address</c> critical option, replacing any earlier value, including one given to
    /// <see cref="AddCriticalOption"/>, to limit the client addresses the certificate may be used from.
    /// </summary>
    /// <param name="addresses">Addresses or networks in CIDR form, such as <c>10.0.0.0/8</c> or <c>::1</c>.</param>
    /// <returns>A new instance of <see cref="SshCertificateBuilder"/> with the specified source addresses.</returns>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="addresses"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">Thrown when <paramref name="addresses"/> is empty or holds a <see langword="null"/> or empty entry.</exception>
    public SshCertificateBuilder SetSourceAddresses(params IEnumerable<string> addresses)
    {
        ArgumentNullException.ThrowIfNull(addresses);

        var list = addresses.ToList();
        if (list.Count == 0 || list.Any(String.IsNullOrEmpty)) {
            throw new ArgumentException("Give at least one address, and no null or empty ones", nameof(addresses));
        }

        return this with { _criticalOptions = _criticalOptions.SetItem(SshCriticalOptions.SourceAddress, String.Join(',', list)) };
    }


    /// <summary>Sets or removes the <c>verify-required</c> critical option.</summary>
    /// <param name="required">Whether to require a security key to verify the user, for example by PIN.</param>
    /// <returns>A new instance of <see cref="SshCertificateBuilder"/> with or without the option.</returns>
    public SshCertificateBuilder SetVerifyRequired(bool required = true)
        => this with {
            _criticalOptions = required
                ? _criticalOptions.SetItem(SshCriticalOptions.VerifyRequired, null)
                : _criticalOptions.Remove(SshCriticalOptions.VerifyRequired)
        };


    /// <summary>
    /// Adds a critical option. An SSH implementation refuses a certificate carrying a critical option it does
    /// not recognise.
    /// </summary>
    /// <param name="name">The option name. Names outside <see cref="SshCriticalOptions"/> conventionally take the form <c>name@domain</c>.</param>
    /// <param name="value">The value, or <see langword="null"/> for a flag. See <see cref="CriticalOptions"/>.</param>
    /// <returns>A new instance of <see cref="SshCertificateBuilder"/> with the option added.</returns>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="name"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">
    /// Thrown when <paramref name="name"/> is empty, or is already present with a different value. Adding the
    /// same name and value again changes nothing.
    /// </exception>
    public SshCertificateBuilder AddCriticalOption(string name, string? value = null)
        => this with { _criticalOptions = AddOption(_criticalOptions, name, value, "critical option") };


    /// <summary>Adds an extension. An SSH implementation ignores an extension it does not recognise.</summary>
    /// <param name="name">The extension name, such as one from <see cref="SshCertificateExtensions"/>. Others conventionally take the form <c>name@domain</c>.</param>
    /// <param name="value">The value, or <see langword="null"/> for a flag. See <see cref="CriticalOptions"/>.</param>
    /// <returns>A new instance of <see cref="SshCertificateBuilder"/> with the extension added.</returns>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="name"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">
    /// Thrown when <paramref name="name"/> is empty, or is already present with a different value. Adding the
    /// same name and value again changes nothing.
    /// </exception>
    public SshCertificateBuilder AddExtension(string name, string? value = null)
        => this with { _extensions = AddOption(_extensions, name, value, "extension") };


    /// <summary>Adds extensions that are flags, such as those in <see cref="SshCertificateExtensions"/>.</summary>
    /// <param name="names">The extension names.</param>
    /// <returns>A new instance of <see cref="SshCertificateBuilder"/> with the extensions added.</returns>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="names"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">Thrown as for <see cref="AddExtension"/>.</exception>
    public SshCertificateBuilder AddExtensions(params IEnumerable<string> names)
    {
        ArgumentNullException.ThrowIfNull(names);
        return names.Aggregate(this, (builder, name) => builder.AddExtension(EnsureNotNull(name, nameof(names))));
    }


    /// <summary>Sets the subject public key the certificate is for.</summary>
    /// <param name="publicKey">The subject's public key.</param>
    /// <returns>A new instance of <see cref="SshCertificateBuilder"/> with the specified public key.</returns>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="publicKey"/> is <see langword="null"/>.</exception>
    public SshCertificateBuilder SetPublicKey(SshPublicKey publicKey)
    {
        ArgumentNullException.ThrowIfNull(publicKey);
        return this with { PublicKey = publicKey };
    }


    /// <summary>Sets the subject public key from a <c>.pub</c> line, as <see cref="SshPublicKey.Parse"/> reads it.</summary>
    /// <param name="publicKeyLine">The subject's public key line.</param>
    /// <returns>A new instance of <see cref="SshCertificateBuilder"/> with the specified public key.</returns>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="publicKeyLine"/> is <see langword="null"/>.</exception>
    /// <exception cref="NotSupportedException">Thrown when the line holds a certificate or an unsupported key type.</exception>
    /// <exception cref="FormatException">Thrown when the line is malformed.</exception>
    public SshCertificateBuilder SetPublicKey(string publicKeyLine)
        => SetPublicKey(SshPublicKey.Parse(publicKeyLine));


    /// <summary>
    /// Sets the algorithm of the key pair generated when no public key is set. Without this, an Ed25519 key is
    /// generated.
    /// </summary>
    /// <param name="algorithm">An RSA algorithm, or ECDSA on nistP256, nistP384 or nistP521.</param>
    /// <returns>A new instance of <see cref="SshCertificateBuilder"/> with the specified key algorithm.</returns>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="algorithm"/> is <see langword="null"/>.</exception>
    /// <exception cref="NotSupportedException">Thrown when the algorithm is not one SSH supports.</exception>
    public SshCertificateBuilder SetKeyAlgorithm(KeyAlgorithm algorithm)
    {
        ArgumentNullException.ThrowIfNull(algorithm);

        switch (algorithm.Family) {
            case KeyAlgorithmFamily.Rsa:
                break;
            case KeyAlgorithmFamily.ECDsa:
                SshKeyTypes.GetCurve(algorithm.Curve!.Value);
                break;
            default:
                throw new NotSupportedException($"SSH supports RSA, ECDSA and Ed25519 keys, not {algorithm.Name}");
        }

        return this with { KeyAlgorithm = algorithm };
    }


    /// <summary>
    /// Sets the hash an RSA certificate authority signs with: SHA-256 for <c>rsa-sha2-256</c> or SHA-512 for
    /// <c>rsa-sha2-512</c>. SHA-1 <c>ssh-rsa</c> signatures are never produced.
    /// </summary>
    /// <param name="hashAlgorithm"><see cref="HashAlgorithmName.SHA256"/> or <see cref="HashAlgorithmName.SHA512"/>.</param>
    /// <returns>A new instance of <see cref="SshCertificateBuilder"/> with the specified hash.</returns>
    /// <exception cref="ArgumentException">Thrown when <paramref name="hashAlgorithm"/> is neither SHA-256 nor SHA-512.</exception>
    public SshCertificateBuilder SetRsaHashAlgorithm(HashAlgorithmName hashAlgorithm)
    {
        if (SshKeyTypes.GetRsaSignatureFormat(hashAlgorithm) == null) {
            throw new ArgumentException($"SSH RSA signatures use SHA-256 or SHA-512, not {hashAlgorithm.Name}", nameof(hashAlgorithm));
        }

        return this with { RsaHashAlgorithm = hashAlgorithm };
    }


    /// <summary>Sets the certificate authority key that signs the certificate.</summary>
    /// <param name="key">The CA key. The builder never disposes it.</param>
    /// <returns>A new instance of <see cref="SshCertificateBuilder"/> with the specified CA.</returns>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="key"/> is <see langword="null"/>.</exception>
    public SshCertificateBuilder SetCertificateAuthority(SshKey key)
    {
        ArgumentNullException.ThrowIfNull(key);
        return this with { CaKey = key };
    }


    /// <summary>Sets the certificate authority key that signs the certificate.</summary>
    /// <param name="key">The CA key: RSA, or ECDSA on nistP256, nistP384 or nistP521. The builder never disposes it.</param>
    /// <returns>A new instance of <see cref="SshCertificateBuilder"/> with the specified CA.</returns>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="key"/> is <see langword="null"/>.</exception>
    /// <exception cref="NotSupportedException">Thrown when the key is of a type or curve SSH does not support.</exception>
    public SshCertificateBuilder SetCertificateAuthority(CertificateKey key)
        //The wrapper holds nothing but the caller's key, so it is never disposed and the caller's key survives it
        => SetCertificateAuthority(new SshKey(key));


    /// <summary>Sets the certificate authority key that signs the certificate.</summary>
    /// <param name="key">The CA key: RSA, or ECDSA on nistP256, nistP384 or nistP521. The builder never disposes it.</param>
    /// <returns>A new instance of <see cref="SshCertificateBuilder"/> with the specified CA.</returns>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="key"/> is <see langword="null"/>.</exception>
    /// <exception cref="NotSupportedException">Thrown when the key is of a type or curve SSH does not support.</exception>
    public SshCertificateBuilder SetCertificateAuthority(AsymmetricAlgorithm key)
        => SetCertificateAuthority(new CertificateKey(key));


    /// <summary>
    /// Creates the certificate, signed by the certificate authority. When no public key is set, a key pair is
    /// generated and returned in <see cref="SshCertificate.Key"/>; dispose the certificate to release it.
    /// </summary>
    /// <returns>The signed certificate.</returns>
    /// <exception cref="InvalidOperationException">
    /// Thrown when no certificate authority is set, the validity period ends before it starts, a key algorithm
    /// is set alongside a public key, or an RSA hash is set for a CA that is not RSA.
    /// </exception>
    public SshCertificate Create()
    {
        var ca = CaKey ?? throw new InvalidOperationException($"Call {nameof(SetCertificateAuthority)}(...) first to set the key that signs the certificate");
        var isRsaCa = ca.PublicKey.KeyType == SshKeyTypes.Rsa;
        if (RsaHashAlgorithm != null && !isRsaCa) {
            throw new InvalidOperationException($"An RSA hash algorithm is set but the certificate authority is a {ca.PublicKey.KeyType} key");
        }
        if (KeyAlgorithm != null && PublicKey != null) {
            throw new InvalidOperationException("A key algorithm is set for a generated key, but a public key is set as well");
        }

        var validAfter = GetUnixSeconds(NotBefore, 0);
        var validBefore = GetUnixSeconds(NotAfter, UInt64.MaxValue);
        if (validAfter >= validBefore) {
            throw new InvalidOperationException($"The validity period must end after it starts: {NotBefore:O} is not before {NotAfter:O}");
        }

        var generated = PublicKey == null ? GenerateKey() : null;
        try {
            var subject = generated?.PublicKey ?? PublicKey!;
            var keyType = subject.KeyType + CertificateKeyTypeSuffix;

            var writer = new SshWriter();
            writer.WriteString(keyType);
            writer.WriteString(RandomNumberGenerator.GetBytes(NonceSize));
            //The certificate carries the subject key's fields as they follow the key type in its blob
            writer.WriteRaw(subject.Blob.Span[(4 + Encoding.UTF8.GetByteCount(subject.KeyType))..]);
            writer.WriteUInt64(Serial ?? BinaryPrimitives.ReadUInt64BigEndian(RandomNumberGenerator.GetBytes(8)));
            writer.WriteUInt32((uint)CertificateType);
            writer.WriteString(KeyId);
            writer.WriteString(GetPackedStrings(Principals));
            writer.WriteUInt64(validAfter);
            writer.WriteUInt64(validBefore);
            writer.WriteString(GetPackedOptions(_criticalOptions));
            writer.WriteString(GetPackedOptions(_extensions));
            writer.WriteString(ReadOnlySpan<byte>.Empty);
            writer.WriteString(ca.PublicKey.Blob.Span);

            var signedData = writer.GetBytes();
            writer.WriteString(isRsaCa
                ? ca.Sign(signedData, RsaHashAlgorithm ?? HashAlgorithmName.SHA512)
                : ca.Sign(signedData));

            return new SshCertificate(writer.GetBytes(), null, generated);

        } catch {
            generated?.Dispose();
            throw;
        }
    }


    private SshKey GenerateKey()
        => KeyAlgorithm == null ? SshKey.CreateEd25519() : SshKey.Create(KeyAlgorithm);


    private static ulong GetUnixSeconds(DateTimeOffset? time, ulong unbounded)
    {
        if (time == null) {
            return unbounded;
        }

        var seconds = time.Value.ToUnixTimeSeconds();
        return seconds >= 0
            ? (ulong)seconds
            : throw new InvalidOperationException($"An SSH certificate's validity cannot start or end before the Unix epoch: {time:O}");
    }


    private static byte[] GetPackedStrings(IEnumerable<string> values)
    {
        var writer = new SshWriter();
        foreach (var value in values) {
            writer.WriteString(value);
        }
        return writer.GetBytes();
    }


    /// <summary>
    /// Packs options as <c>PROTOCOL.certkeys</c> lays them out: each a name followed by its data, sorted by
    /// the name's UTF-8 bytes as <c>ssh-keygen</c> sorts them. A flag's data is empty; a value's data is the
    /// value as an SSH string.
    /// </summary>
    private static byte[] GetPackedOptions(ImmutableDictionary<string, string?> options)
    {
        var writer = new SshWriter();
        foreach (var (name, value) in options.Select(option => (Name: Encoding.UTF8.GetBytes(option.Key), option.Value)).OrderBy(option => option.Name, Utf8Order)) {
            writer.WriteString(name);
            if (value == null) {
                writer.WriteString(ReadOnlySpan<byte>.Empty);
            } else {
                var data = new SshWriter();
                data.WriteString(value);
                writer.WriteString(data.GetBytes());
            }
        }
        return writer.GetBytes();
    }


    private static ImmutableDictionary<string, string?> AddOption(ImmutableDictionary<string, string?> options, string name, string? value, string kind)
    {
        ArgumentNullException.ThrowIfNull(name);
        if (name.Length == 0) {
            throw new ArgumentException($"A {kind} name must not be empty", nameof(name));
        }

        if (options.TryGetValue(name, out var existing)) {
            return existing == value
                ? options
                : throw new ArgumentException($"The {kind} '{name}' is already set to a different value; a certificate carries each name once", nameof(name));
        }

        return options.Add(name, value);
    }


    private static DateTimeOffset EnsureNotBeforeEpoch(DateTimeOffset time, string paramName)
        => time >= DateTimeOffset.UnixEpoch
            ? time
            : throw new ArgumentOutOfRangeException(paramName, time, "An SSH certificate's validity cannot start or end before the Unix epoch");


    private static T EnsureNotNull<T>(T? value, string paramName) where T : class
        => value ?? throw new ArgumentException("The collection must not contain null", paramName);


    private SshKey? CaKey { get; init; }

    private ImmutableDictionary<string, string?> _criticalOptions { get; init; } = ImmutableDictionary.Create<string, string?>(StringComparer.Ordinal);

    private ImmutableDictionary<string, string?> _extensions { get; init; } = ImmutableDictionary.Create<string, string?>(StringComparer.Ordinal);


    private static readonly Comparer<byte[]> Utf8Order = Comparer<byte[]>.Create((x, y) => x.AsSpan().SequenceCompareTo(y));

    private const string CertificateKeyTypeSuffix = "-cert-v01@openssh.com";
    private const int NonceSize = 32;
}
