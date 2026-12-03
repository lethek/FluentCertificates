# Security Policy

## Supported versions

Only the latest release of the FluentCertificates packages receives security fixes. While the version number is
below 1.0.0, a fix may arrive in a release that also has breaking changes.

## Reporting a vulnerability

Report it privately through [GitHub's vulnerability reporting form](https://github.com/lethek/FluentCertificates/security/advisories/new).
Please don't open a public issue or pull request for it.

Include the package and version, the target framework and operating system, what an attacker gains, and the
smallest code or input that reproduces it. Never include a private key that is in real use.

## Scope

FluentCertificates is a library for building, reading, finding and exporting certificates and CRLs. It is not a
certificate authority and does not enforce an issuance policy.

These are examples of vulnerabilities:

- The library encodes something other than what the caller described, in a way that weakens it.
- Data from someone else, such as a signing request or a loaded CRL, changes what the caller set explicitly.
- A signature verifies when it shouldn't.
- Private key material is exposed or left behind where the documentation says it isn't.

These are not, because the decision belongs to the caller:

- Whether a requester is entitled to the name or extensions they asked for.
- Whether a certificate or CRL should be trusted.
- A certificate the caller configured that a policy, such as the CA/Browser Forum's, would reject.
