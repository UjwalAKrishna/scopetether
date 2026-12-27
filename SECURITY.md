# Security Policy

## Supported versions

Only the latest release of scopetether receives security fixes. Older versions are not patched; upgrade to the most recent release.

## Reporting a vulnerability

Please do not open a public issue for security problems.

Report vulnerabilities through GitHub private vulnerability reporting on this repository: go to the **Security** tab and choose **Report a vulnerability**. This keeps the report private between you and the maintainers until a fix is available.

Include:

- the scopetether version (`scopetether --version`) and Node.js version
- the steps or input needed to reproduce the issue
- the impact you expect

You can expect an acknowledgement within a few business days. Confirmed issues are fixed in a new release, and the advisory is published once users have had a reasonable chance to upgrade.

## Scope

These are vulnerabilities:

- a request that reaches a target although the scope file does not allow it
- credentials of an identity sent to a host outside its `hosts`, or written to the log
- traffic that continues after `scopetether kill`
- the CA key readable by other users, or a certificate issued for something other than an intercepted host

These are documented limits, not vulnerabilities: a tool that does not use the proxy, other processes on the same machine using the gateway while it runs, and secrets scopetether was not told about appearing in the log.

Do not include client data, credentials or logs of real engagements in a report.
