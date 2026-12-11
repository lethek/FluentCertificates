namespace FluentCertificates;

/// <summary>
/// A Docker container holding OpenSSH's <c>sshd</c> and <c>ssh</c>, for tests that log in with certificates.
/// The client runs inside the container and connects to <c>localhost</c>, so no port is published and
/// nothing is bind-mounted; files move in and out through <c>docker exec</c>. That keeps it working against
/// a remote <c>DOCKER_HOST</c>.
/// </summary>
/// <remarks>
/// The server trusts user certificates from the CA given to <see cref="StartSshdAsync"/> and has no other way
/// to log in: no passwords and no <c>authorized_keys</c>. It has one user, <see cref="User"/>.
/// </remarks>
internal sealed class SshdContainer : IAsyncDisposable
{
    public const string User = "alice";
    public const string HostKeyPath = "/etc/ssh/host_key";
    public const string HostName = "localhost";
    public const string RevokedKeysPath = "/etc/ssh/revoked.krl";

    /// <summary>Alpine 3.23, which ships OpenSSH 10.2p1, the version FC-126's interop findings were checked against.</summary>
    public static readonly Image Alpine323 = new("alpine-3.23", "alpine:3.23");

    /// <summary>
    /// Alpine edge, which ships OpenSSH 10.6p2, the first Alpine with the <c>ssh-mldsa44-ed25519</c> names
    /// and the first OpenSSH to trust that type as a user CA by default. Edge moves, so this tracks later
    /// OpenSSH releases; move to the first stable Alpine with 10.6p2 or later once there is one.
    /// </summary>
    public static readonly Image AlpineEdge = new("alpine-edge", "alpine:edge");

    private static readonly TimeSpan CommandLimit = TimeSpan.FromSeconds(60);


    private SshdContainer(string id)
        => _id = id;


    /// <summary>The full path to <c>docker</c>, or <see langword="null"/> if it is not on <c>PATH</c>.</summary>
    public static string? DockerPath { get; } = ExternalTool.FindOnPath("docker");


    /// <summary>
    /// Starts a container from <paramref name="image"/>, or <see cref="Alpine323"/> when it is
    /// <see langword="null"/>, building the image the first time. The container stops itself after ten minutes.
    /// </summary>
    public static async Task<SshdContainer> StartAsync(Image? image = null)
    {
        image ??= Alpine323;
        await image.Built.Value;
        var (exitCode, output, error) = await RunDockerAsync(CommandLimit, null, "run", "-d", "--rm", image.Tag, "sleep", "600");
        if (exitCode != 0) {
            throw new InvalidOperationException($"docker run failed: {error}");
        }

        return new SshdContainer(output.Trim());
    }


    /// <summary>Runs a shell script inside the container.</summary>
    public Task<(int ExitCode, string Output, string Error)> ExecAsync(string script)
        => RunDockerAsync(CommandLimit, script, "exec", "-i", _id, "sh", "-s");


    /// <summary>Writes a file inside the container, readable only by its owner when <paramref name="isPrivate"/>.</summary>
    public async Task WriteFileAsync(string path, string content, bool isPrivate = false)
    {
        var mode = isPrivate ? "600" : "644";
        var (exitCode, _, error) = await RunDockerAsync(CommandLimit, content, "exec", "-i", _id, "sh", "-c", $"cat > '{path}' && chmod {mode} '{path}'");
        if (exitCode != 0) {
            throw new InvalidOperationException($"Writing {path} in the container failed: {error}");
        }
    }


    /// <summary>
    /// Generates a key pair inside the container with <c>ssh-keygen</c> and returns its public half, as a
    /// subject would hand over its <c>.pub</c> file.
    /// </summary>
    /// <param name="path">Where to write the private key; the public key goes beside it in <c>.pub</c>.</param>
    /// <param name="type">The type, as <c>ssh-keygen -t</c> names it.</param>
    public async Task<SshPublicKey> GenerateKeyAsync(string path, string type = "ed25519")
    {
        var (exitCode, output, error) = await ExecAsync($"ssh-keygen -q -t {type} -N '' -C '' -f '{path}' && cat '{path}.pub'");
        if (exitCode != 0) {
            throw new InvalidOperationException($"ssh-keygen failed in the container: {error}");
        }

        return SshPublicKey.Parse(output.Trim());
    }


    /// <summary>
    /// Starts <c>sshd</c> with the host key at <see cref="HostKeyPath"/>, its certificate if one has been
    /// written to <c>-cert.pub</c> beside it, <paramref name="userCa"/> as its only trusted user CA and, when
    /// given, <paramref name="revokedKeys"/> as its <c>RevokedKeys</c> file. Returns once <c>sshd</c> accepts
    /// connections.
    /// </summary>
    public async Task StartSshdAsync(SshPublicKey userCa, ReadOnlyMemory<byte>? revokedKeys = null)
    {
        await WriteFileAsync("/etc/ssh/user_ca.pub", userCa + "\n");
        if (revokedKeys != null) {
            //docker exec carries text, so the binary KRL travels as base64
            await WriteFileAsync(RevokedKeysPath + ".b64", Convert.ToBase64String(revokedKeys.Value.Span));
            var (decodeExitCode, _, decodeError) = await ExecAsync($"base64 -d '{RevokedKeysPath}.b64' > '{RevokedKeysPath}'");
            if (decodeExitCode != 0) {
                throw new InvalidOperationException($"Decoding the KRL in the container failed: {decodeError}");
            }
        }

        var (exitCode, output, error) = await ExecAsync($$"""
            set -e
            [ -f {{HostKeyPath}} ] || ssh-keygen -q -t ed25519 -N '' -f {{HostKeyPath}}
            {
              echo 'HostKey {{HostKeyPath}}'
              [ ! -f {{HostKeyPath}}-cert.pub ] || echo 'HostCertificate {{HostKeyPath}}-cert.pub'
              [ ! -f {{RevokedKeysPath}} ] || echo 'RevokedKeys {{RevokedKeysPath}}'
              #sshd 10 otherwise defers connections from a source after a failed login, failing later logins for an unrelated reason
              echo 'PerSourcePenalties no'
              echo 'TrustedUserCAKeys /etc/ssh/user_ca.pub'
              echo 'AuthorizedKeysFile none'
              echo 'PasswordAuthentication no'
              echo 'KbdInteractiveAuthentication no'
              echo 'LogLevel VERBOSE'
            } > /etc/ssh/sshd_test_config
            /usr/sbin/sshd -f /etc/ssh/sshd_test_config -E /var/log/sshd.log
            for i in $(seq 100); do
              ssh-keyscan -T 1 {{HostName}} >/dev/null 2>&1 && exit 0
              sleep 0.1
            done
            echo 'sshd did not start listening' >&2
            exit 1
            """);
        if (exitCode != 0) {
            throw new InvalidOperationException($"Starting sshd failed: {output}{error}");
        }
    }


    /// <summary>
    /// Runs <c>echo authenticated</c> over <c>ssh</c> as <see cref="User"/>, with the identity at
    /// <paramref name="identityPath"/> (and its <c>-cert.pub</c>), trusting only host keys certified by
    /// <paramref name="hostCa"/> or, when it is <see langword="null"/>, only the host key itself.
    /// </summary>
    /// <returns>The client's exit code, its output, and its error output followed by <c>sshd</c>'s log.</returns>
    public async Task<(int ExitCode, string Output, string Error)> LoginAsync(string identityPath, SshPublicKey? hostCa)
    {
        var knownHosts = hostCa != null
            ? $"echo '@cert-authority {HostName} {hostCa}' > /root/known_hosts"
            : $"echo \"{HostName} $(cat {HostKeyPath}.pub)\" > /root/known_hosts";

        var (exitCode, output, error) = await ExecAsync($"""
            {knownHosts}
            ssh -i '{identityPath}' -o IdentitiesOnly=yes -o UserKnownHostsFile=/root/known_hosts -o GlobalKnownHostsFile=/dev/null \
                -o StrictHostKeyChecking=yes -o BatchMode=yes -o ConnectTimeout=10 {User}@{HostName} echo authenticated
            """);

        var (_, log, _) = await ExecAsync("cat /var/log/sshd.log");
        return (exitCode, output, error + "\n--- sshd log ---\n" + log);
    }


    /// <summary>Removes the container. Never throws, so it cannot mask a test failure.</summary>
    public async ValueTask DisposeAsync()
    {
        try {
            await RunDockerAsync(TimeSpan.FromSeconds(30), null, "rm", "-f", _id);
        } catch (Exception) {
            //The container stops itself when its ten-minute sleep ends, and --rm removes it then
        }
    }


    /// <summary>Whether a Docker daemon answers within 20 seconds. Probed once.</summary>
    public static Lazy<Task<bool>> IsDockerAvailable { get; } = new(async () => {
        if (DockerPath == null) {
            return false;
        }

        try {
            var (exitCode, _, _) = await RunDockerAsync(TimeSpan.FromSeconds(20), null, "version", "--format", "{{.Server.Version}}");
            return exitCode == 0;
        } catch (TimeoutException) {
            return false;
        }
    });


    /// <summary>An image with <c>sshd</c>, <c>ssh</c> and the user <see cref="User"/>, built from an Alpine base image.</summary>
    public sealed class Image
    {
        public Image(string name, string baseImage)
        {
            Tag = $"fluentcertificates-ssh-tests-sshd:{name}";
            var dockerfile = $"""
                FROM {baseImage}
                RUN apk add --no-cache openssh-server openssh-client \
                 && adduser -D alice \
                 && sed -i 's/^alice:!:/alice:*:/' /etc/shadow
                """;

            Built = new Lazy<Task>(async () => {
                var (exitCode, _, error) = await RunDockerAsync(TimeSpan.FromMinutes(5), dockerfile, "build", "-q", "-t", Tag, "-");
                if (exitCode != 0) {
                    throw new InvalidOperationException($"docker build failed: {error}");
                }
            });
        }


        public string Tag { get; }

        /// <summary>Builds the image once, on first use.</summary>
        public Lazy<Task> Built { get; }
    }


    private static Task<(int ExitCode, string Output, string Error)> RunDockerAsync(TimeSpan limit, string? standardInput, params string[] arguments)
        => ExternalTool.RunAsync(DockerPath ?? throw new InvalidOperationException("docker is not on PATH"), limit, standardInput, arguments);


    private readonly string _id;
}


/// <summary>
/// Skips a test when no Docker daemon answers. The test reports as skipped, never as passed.
/// </summary>
[AttributeUsage(AttributeTargets.Class | AttributeTargets.Method)]
public sealed class SkipUnlessDockerAvailableAttribute() : SkipAttribute("No Docker daemon answered; set DOCKER_HOST to one that does")
{
    /// <inheritdoc />
    public override async Task<bool> ShouldSkip(TestRegisteredContext context)
        => !await SshdContainer.IsDockerAvailable.Value;
}
