# Security policy

Please report suspected vulnerabilities through GitHub's private vulnerability reporting for `gouveatech/authorization`. Do not include customer records, production credentials, or live tenant data in reports or test cases.

The package is an authorization component, not an application security boundary by itself. Review [THREAT-MODEL.md](THREAT-MODEL.md) and ensure consumers load resources with tenant-aware predicates, use trusted request context, and map provider failures to a closed result.

The current `0.1.0` candidate has not been tagged or released. Security fixes will be handled before any stable publication.
