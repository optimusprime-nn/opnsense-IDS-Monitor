---
title: Code signing policy
nav_order: 8
---

# Code signing policy

Free code signing provided by [SignPath.io](https://about.signpath.io), certificate by
[SignPath Foundation](https://signpath.org).

The Windows programs and installer of IPS Watch (`IPSWatch.exe`, `ipswatch-cli.exe` and
`IPSWatch-Setup-<version>.exe`) are signed for releases published on the
[releases page](https://github.com/optimusprime-nn/opnsense-IDS-Monitor/releases).

## How releases are built

- Every release is built by the [release workflow](https://github.com/optimusprime-nn/opnsense-IDS-Monitor/blob/main/.github/workflows/release.yml)
  on GitHub's own Windows runners, from the tagged commit in this repository. Nothing built on a
  personal computer is signed.
- The workflow runs the full test suite first. It signs the programs, builds the installer around
  the signed programs, signs the installer, and publishes the SHA-256 of every file.
- Each signing request is approved by hand before it is signed. The release is then a draft
  until a maintainer reviews and publishes it.
- Only this project's own code is signed. The open-source libraries it is built from are
  compiled into the programs, and none is signed separately.

## Team roles

| Role | Who |
| --- | --- |
| Committers and reviewers | [optimusprime-nn](https://github.com/optimusprime-nn) |
| Approvers (approve each signing request) | [optimusprime-nn](https://github.com/optimusprime-nn) |

Every team member uses multi-factor authentication for GitHub and SignPath.

## Privacy

This program will not transfer any information to other networked systems unless specifically
requested by the user or the person installing or operating it.

IPS Watch only talks to the systems you configure: your OPNsense firewall, your DNS servers and
the notification services you set up. The one exception is **Who owns it?** on the host page.
Only when you click it, the one public address shown is sent to `rdap.org`, and its name is
looked up through your own DNS resolver. See [Security and privacy](security.html).

## Reporting a problem

To report a signed file that misbehaves, or a security problem, open a private
[security advisory](https://github.com/optimusprime-nn/opnsense-IDS-Monitor/security/advisories/new).
