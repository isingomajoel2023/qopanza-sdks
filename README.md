# Qopanza SDKs

Official client libraries for [Qopanza](https://qopanza.com), the AI
security engineer for teams shipping with AI.

- **Your AI Security Engineer, where you build:** have it review a project or
  every pull request, give it work in plain words, and read the risks it
  finds. From a terminal, Python, TypeScript or your AI coding tool.
- **Pentests from your code or CI:** start an automated, authorized pentest
  of a web app, mobile app or AI agent you own, follow it, and get the
  findings and fixes.
- **Secure your AI agents:** give each agent its own identity, check every
  action against your policies, and ask a person to approve risky ones.
- **Post-quantum cryptography:** encrypt and sign with the NIST standards
  (ML-KEM-768, ML-DSA-65, SLH-DSA-SHA2-128S) without holding the key
  material yourself, and find the cryptography a quantum computer breaks.

## Install

| Language | Install | Registry |
|---|---|---|
| Python | `pip install qopanza` | [PyPI](https://pypi.org/project/qopanza/) |
| TypeScript / JavaScript | `npm install qopanza` | [npm](https://www.npmjs.com/package/qopanza) |
| Go | `go get github.com/isingomajoel2023/qopanza-sdks/go/qopanza` | — |
| Rust | `cargo add qopanza` | [crates.io](https://crates.io/crates/qopanza) |
| Java | `com.qopanza:qopanza` | [Maven Central](https://central.sonatype.com/artifact/com.qopanza/qopanza) |
| C# / .NET | `dotnet add package Qopanza.Sdk` | [NuGet](https://www.nuget.org/packages/Qopanza.Sdk) |
| Ruby | `gem install qopanza` | [RubyGems](https://rubygems.org/gems/qopanza) |
| PHP | `composer require qopanza/sdk` | [Packagist](https://packagist.org/packages/qopanza/sdk) |
| C++ | CMake, see [`cpp/`](cpp/) | — |

Go has no registry by design: `go get` fetches straight from this
repository. C++ has no dominant one, so it builds from source.

### For AI coding agents: the MCP server

[`mcp-server/`](mcp-server/) is not a client library but a tool server for
Claude Code, Codex, Cursor, Windsurf and Claude Desktop. It puts your AI
Security Engineer in the chat: it reviews the open project, and your agent
applies the fixes.

```bash
claude mcp add qopanza --scope user -e QOPANZA_API_KEY=qsk_... -- npx -y qopanza-mcp@latest
```

Published on npm as [`qopanza-mcp`](https://www.npmjs.com/package/qopanza-mcp).
Agents that run in the cloud (Lovable, Base44, Replit) cannot launch `npx`, and
connect to the hosted server at `https://api.qopanza.com/mcp` with the
same API key instead. Setup for every agent is in its
[README](mcp-server/README.md).

## Getting started

```bash
pip install qopanza
export QOPANZA_API_KEY=qsk_...

qopanza engineer review .        # your AI Security Engineer reviews this project
```

```python
from qopanza import QopanzaClient

client = QopanzaClient(api_key="qsk_...")

# Encrypt without ever handling the key
sealed = client.encrypt(plaintext=b"card number, health record, anything")
assert client.decrypt(**sealed) == b"card number, health record, anything"
```

Every SDK follows the same shape. Each directory has its own README with
the idiomatic version for that language.

**Get an API key** at [qopanza.com](https://qopanza.com) — the free tier
needs no card.

## What each SDK does and does not do

**Does:** key encapsulation and signatures against the NIST
post-quantum standards, hybrid classical+PQC modes, cryptographic
inventory, repository and live-site scanning, and the remediation plan
that goes with a finding.

**Does not:** implement the cryptography itself. These are clients. The
primitives run server-side against [liboqs](https://openquantumsafe.org),
which is the point — a client library that shipped its own
implementation of ML-KEM would be asking you to trust our C, and you
should not have to.

## Versioning

Each SDK is versioned independently. Below `1.0.0` the interface may
change between minor versions; the release notes say so when it does.

## Contributing

Issues and pull requests are welcome. The SDKs are generated against
[`docs/openapi.json`](https://qopanza.com) and hand-finished, so a
report of an endpoint that does not round-trip correctly is especially
useful.

**Security issues do not belong in a public issue.** Email
security@qopanza.com — we will confirm within one working day.

## Licence

Apache-2.0. See [LICENSE](LICENSE).

© Gsente LLC
