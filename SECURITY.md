# Security policy

## Reporting a vulnerability

Please do not report security vulnerabilities through public GitHub issues, pull requests or discussions.

Report them through **GitHub private vulnerability reporting**. Open the
[Security tab](https://github.com/nokia-steward/ncm-issuer/security/advisories) and choose *Report a vulnerability*. The report stays
private until an advisory is published.

## What to include

The more of this you can provide, the faster we can triage:

* the ncm-issuer version (chart and image) plus the cert-manager and Kubernetes versions,
* the commit you tested against,
* steps to reproduce, including a proof of concept if you have one,
* the behaviour you observed and the behaviour you expected,
* the impact you think it has, with a CVSS vector if you can provide one.

## What to expect

* We acknowledge new reports and keep you updated while we investigate.
* We agree the severity and a remediation timeline with you, based on impact and complexity.
* Fixes ship in a normal release. The release notes describe the issue once a fix is available.
* Each confirmed vulnerability is published as a GitHub security advisory with a CVE ID assigned by GitHub.
* Tell us how you would like to be credited, or say if you would rather stay anonymous.

Please keep the report confidential until a fix is released.

## Supported versions

Fixes are made on the latest release line only. Upgrade to the most recent
[release](https://github.com/nokia-steward/ncm-issuer/releases) before reporting, so the issue can be confirmed against current code.

| Version | Supported |
| ------- | --------- |
| 1.3.x   | Yes       |
| < 1.3   | No        |
