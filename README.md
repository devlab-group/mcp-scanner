# DevLab MCP Scanner

[![Release](https://img.shields.io/github/v/release/devlab-group/mcp-scanner)](https://github.com/devlab-group/mcp-scanner/releases)
[![License](https://img.shields.io/github/license/devlab-group/mcp-scanner)](LICENSE)

**DevLab MCP Scanner** (`mcp-scanner`) is a security scanner for Model Context
Protocol (MCP) servers. It shows what an attacker could do through a server's
tools, and it reports what it could not check, so `SAFE` means the analysis
actually ran.

What it scans:

- a source tree in Go, Python, JavaScript, TypeScript, Java or Rust
- a published npm or PyPI package, without running its install scripts
- a live server, remote or stdio

What it finds:

- command and argument injection, path traversal and SSRF reachable from tool
  inputs
- servers that answer anyone on the network or any web page
- poisoned tool descriptions and hidden instructions
- vulnerable dependencies

```sh
go install github.com/devlab-group/mcp-scanner/cmd/mcp-scanner@latest
mcp-scanner source ./my-mcp-server
mcp-scanner package npm:@example/mcp-server@1.0.0
```

To check every pull request of your MCP server, add the
[GitHub Action](#github-actions).

This repository is the open-source Community edition. DevLab's audits run on a
private Audit edition that gets new detection first. See [Editions](#editions).

## Found with DevLab MCP Scanner

We scan a public catalog of more than 4,000 open-source MCP servers
([mcp.devlab.group](https://mcp.devlab.group/servers)). Before we report a
finding, a person confirms it in the code. We report vulnerabilities to
maintainers privately first and publish the details 90 days later
([disclosure policy](https://mcp.devlab.group/disclosure)).

These maintainers fixed what we reported and credited the report in public.
Thank you to all of them.

| Project | Issue | Fixed in | Public credit |
|---|---|---|---|
| [drawio-mcp-server](https://github.com/lgazo/drawio-mcp-server) | HTTP mode let any web page call the tools; an export could write to any path | [v2.5.0](https://github.com/lgazo/drawio-mcp-server/releases/tag/v2.5.0) | [GHSA-jvqm-g5ch-jh76](https://github.com/lgazo/drawio-mcp-server/security/advisories/GHSA-jvqm-g5ch-jh76) |
| [eda-agent](https://github.com/salitronic/eda-agent) | SPICE `.control` blocks could run shell commands and write files | [v0.8.2](https://github.com/salitronic/eda-agent/releases/tag/v0.8.2) | [release notes](https://github.com/salitronic/eda-agent/releases/tag/v0.8.2) |
| [mcp-discord](https://github.com/barryyip0625/mcp-discord) | HTTP mode listened on every interface with no token | [v1.5.3](https://github.com/barryyip0625/mcp-discord/releases/tag/v1.5.3) | [GHSA-4c5x-38cw-mrcx](https://github.com/barryyip0625/mcp-discord/security/advisories/GHSA-4c5x-38cw-mrcx) |
| [pyATS_MCP](https://github.com/automateyournetwork/pyATS_MCP) | the network-device server listened on every interface with no authentication | [PR #22](https://github.com/automateyournetwork/pyATS_MCP/pull/22) | [README](https://github.com/automateyournetwork/pyATS_MCP/blob/main/README.md#security) |
| [mcs-mcp](https://github.com/bbak/mcs-mcp) | a project key with `../` could delete or overwrite files outside the cache | [v0.22.1](https://github.com/bbak/mcs-mcp/releases/tag/v0.22.1) | [GHSA-jwc6-74g5-g2vg](https://github.com/bbak/mcs-mcp/security/advisories/GHSA-jwc6-74g5-g2vg) |
| [org-mcp](https://github.com/andyreagan/org-mcp) | file tools read and wrote outside the notes folder | [v0.3.4](https://pypi.org/project/org-mcp/0.3.4/) | [GHSA-p3p8-6cqq-h766](https://github.com/andyreagan/org-mcp/security/advisories/GHSA-p3p8-6cqq-h766) |

drawio-mcp-server also runs mcp-scanner in
[its CI](https://github.com/lgazo/drawio-mcp-server/blob/main/.github/workflows/server-ci.yml).

## Editions

| | Community | Audit |
|---|---|---|
| Source | open, Apache-2.0, this repository | private |
| Detection | every analyzer documented in this repository | the same, plus detection work not released yet |
| Made for | scanning your own servers, gating CI | DevLab security audits |
| Availability | `go install` or [GitHub releases](https://github.com/devlab-group/mcp-scanner/releases) | not distributed; DevLab runs it in its [audits](https://mcp.devlab.group/pricing) |

Community is the full scanner described in this README. No part of it is
disabled, time-limited or tied to a DevLab account. New detection work is used
in DevLab's audits first and released here later, so a Community release
trails the private edition by at least one release.

## How results work

Every scan ends with a status and a verdict. `SAFE` requires every required
analyzer to finish without a reported coverage gap:

```
COMPLETED + SAFE      required analysis ran, nothing blocking
COMPLETED + UNSAFE    required analysis ran, something blocking
PARTIAL   + UNKNOWN   an analyzer could not finish
ERROR     + UNKNOWN   an analyzer failed
SKIPPED   + UNKNOWN   no analyzer produced usable analysis
```

Timeouts, crashes, unexplained files, and missing statuses downgrade the scan.
An analyzer error is never self-excusing; only an explicit best-effort policy
can exempt it. Skips that could hide source, such as a symlink to a source
directory outside the scan root, also record a limit. Every limit downgrades
the scan.

## Install

```sh
go install github.com/devlab-group/mcp-scanner/cmd/mcp-scanner@latest
```

GitHub releases include prebuilt binaries for Linux, macOS and Windows,
`SHA256SUMS`, and a build provenance attestation for each binary. Verify the
checksum and attestation before running a downloaded binary:

```sh
sha256sum --check --ignore-missing SHA256SUMS
gh attestation verify mcp-scanner_linux_amd64 \
  --repo devlab-group/mcp-scanner \
  --signer-workflow devlab-group/mcp-scanner/.github/workflows/dist.yml \
  --source-ref refs/tags/vX.Y.Z
```

The attestation check verifies that the binary came from this repository's
release workflow and the specified tag. The checksum detects download damage;
because it comes from the same release as the binary, it cannot establish the
binary's origin. The attestation provides that check.

Signature matching requires libyara and a tagged build:

```sh
# Debian, Ubuntu
sudo apt install libyara-dev pkg-config

# Fedora, RHEL
sudo dnf install yara-devel pkgconf-pkg-config

# macOS
brew install yara pkg-config
```

```sh
make build-yara
```

See the [YARA installation guide](https://yara.readthedocs.io/en/stable/gettingstarted.html)
for source builds. If `/usr/local/lib` is outside the linker path, run
`sudo ldconfig` or set `LD_LIBRARY_PATH=/usr/local/lib`. Builds without the
tag report YARA as unavailable.

## Use

Scan a remote server:

```sh
mcp-scanner remote https://mcp.example.com/mcp
```

Scan a trusted stdio server as a child process:

```sh
mcp-scanner stdio -- npx -y @example/mcp-server
```

This runs the target on your machine with your privileges. For untrusted code,
use `source` or `package`, which do not execute it. `runtime stdio` runs only an
absolute, statically linked ELF executable in a container and needs a trusted
snapshot.

Scan the servers declared in your MCP client configuration:

```sh
mcp-scanner known-configs --run
```

`--run` scans remote entries. Stdio entries are skipped unless you also pass
`--include-stdio`, and any skipped stdio entry makes the command exit 3.

Scan a source tree, or a published package:

```sh
mcp-scanner source ./my-mcp-server
mcp-scanner package npm:@example/mcp-server@1.4.0
```

Gate a pipeline:

```sh
mcp-scanner remote https://mcp.example.com/mcp --format sarif --output results.sarif --fail-on high
```

Exit codes:

| Code | Meaning |
|---|---|
| 0 | scan completed, policy passed |
| 1 | bad flags or configuration |
| 2 | scan completed, policy failed |
| 3 | scan could not determine an answer |
| 4 | the scanner itself broke |

`--fail-on` defaults to `high`, so a pipeline that never sets it still stops
on a high or critical finding. Pass `--fail-on none` to report without
gating.

Treat exit code 3 as a pipeline failure. It means the scan did not finish.

### GitHub Actions

[mcp-scanner-action](https://github.com/devlab-group/mcp-scanner-action) runs
the released scanner on your repository:

```yaml
name: MCP Scanner
on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read
  security-events: write # the Security tab
  actions: read # needed for that in a private repository

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: devlab-group/mcp-scanner-action@v1
```

It reads the code and does not run it. The findings appear in the job summary,
in the Security tab of a public repository and next to the changed lines of a
pull request. The action only reports until you set `fail-on: high` or another
severity. It lists what the scan could not check. That fails the job when
nothing could be checked at all, or when you set `fail-on-incomplete: true`.

## What it checks

- MCP protocol conformance, capability declarations against actual behaviour,
  and how the server handles malformed input
- Authentication, token validation and session binding
- Prompt injection, tool poisoning, hidden Unicode and credential harvesting
  in the text a server hands a model
- Source-to-sink dataflow across files, in Go, Python, JavaScript, TypeScript,
  Java and Rust
- Mismatch between what a tool says it does and what its handler reaches
- HTTP endpoints that other machines or web pages can call without credentials,
  including through DNS rebinding, and through a port that the project's own
  `docker run` command or compose file publishes
- Dependency vulnerabilities, read from npm, pnpm and yarn lockfiles among
  others, and package contents, without running install scripts
- Optional sandboxed confirmation of static findings
- Optional model-assisted review that supplements deterministic evidence

## Scanning safely

By default, the scanner discovers capabilities without invoking real tools.

```sh
--active-probes none        connect and read declarations
--active-probes safe        also send malformed protocol messages a correct server must reject
--active-probes tool-calls  permit tools named with --allow-tool-call
```

`safe` is the default. Its `tools/call` probes use an invalid name or a name
that does not exist, which a conforming server rejects before dispatch.
A loose server may dispatch such a request before validating the name. No
setting invokes arbitrary declared tools on a live server or sends intentionally
destructive requests. The runtime analyzer can invoke declared tools only inside
its sandbox.

## Documentation

- [Architecture](docs/architecture.md)
- [Analyzers](docs/analyzers/README.md)
- [Threat model](docs/threat-model.md)
- [Compatibility](docs/compatibility.md)
- [Result schema](docs/result-schema.md)
- [Command line](docs/cli.md)
- [Review hints](docs/review-hints.md)
- [HTTP API](docs/api.md)
- [Release notes for v1.1.0](docs/release-notes/v1.1.0.md)
- [Release notes for v1.1.1](docs/release-notes/v1.1.1.md)
- [Release notes for v1.2.0](docs/release-notes/v1.2.0.md)
- [Release notes for v1.3.0](docs/release-notes/v1.3.0.md)
- [Release notes for v1.4.0](docs/release-notes/v1.4.0.md)
- [Release notes for v1.4.1](docs/release-notes/v1.4.1.md)

## Development

```sh
make check      # gofmt, vet, test, race, vulnerability scan, version check
make build
```

Three rules hold the design together: `SAFE` must mean the analysis ran,
every finding carries evidence, and every analyzer reports what it did not
look at.

## Security

Report vulnerabilities privately. See [SECURITY.md](SECURITY.md).

## License

Apache License 2.0. See [LICENSE](LICENSE). Binaries also include the third-party
components listed in [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES).
