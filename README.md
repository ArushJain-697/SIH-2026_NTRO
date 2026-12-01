# TRACE

[![CI](https://github.com/ArushJain-697/SIH-2026_NTRO/actions/workflows/ci.yml/badge.svg)](https://github.com/ArushJain-697/SIH-2026_NTRO/actions)

TRACE reads packet captures of IPsec tunnels and tells you how secure the setup is, checked against RFC 8221 and RFC 8247.

Give it a pcap or pcapng, plus gateway settings if you have them. It checks 13 controls and gives you a score, how much it could actually see, and a risk level. Each finding has a severity, the packet evidence, the RFC reference and the `swanctl.conf` line that fixes it. Threats are mapped to MITRE ATT&CK, and you get executive and technical HTML reports.

## Run it

```bash
make build
./bin/trace analyze capture.pcap
./bin/trace analyze capture.pcap --gateway facts.json    # with gateway settings
./bin/trace analyze capture.pcap --profile strict
./bin/trace analyze capture.pcap --json
```

## How we built it

- Go 1.22, standard library only.
- Each analysis is separate, with no shared workspace.
- Algorithms are stored as `{alg, key_bits, icv_bits}`, not matched as strings.
- Rules are versioned JSON, with `trace-default` and `strict` profiles.
- You only get a letter grade if we could see at least 70%.
- AI only labels traffic patterns (marked INFERRED). It never changes a verdict, score or risk.

## Controls

| ID | Control | Weight |
|---|---|---|
| C01 | IKE Version | 10 |
| C02 | IKE Encryption | 25 |
| C03 | Integrity and PRF | 15 |
| C04 | DH Group | 20 |
| C05 | Weak Offers | 15 |
| C06 | Negotiation Consistency | 10 |
| C07 | Peer Authentication | 20 |
| C08 | Child SA Suite | 15 |
| C09 | Perfect Forward Secrecy | 15 |
| C10 | SA Lifetimes | 10 |
| C11 | Anti-Replay Window | 10 |
| C12 | Identity Exposure | 5 |
| C13 | Protocol Hygiene | 5 |

## Limits

- No decryption. We only read the unencrypted IKE negotiation and ESP/AH metadata.
- Without gateway settings, C08, C09 and C11 show as UNKNOWN.
- We don't assume NAT just because of port 4500. We compare the hashes.

## Code

```
cmd/trace/    command line
internal/
  pcap/       capture reader
  netdec/     packet decoding
  iana/       algorithm registry
  ike/        IKE parsing
  ipsec/      ESP/AH list
  evidence/   evidence records
  policy/     rule profiles
  assess/     controls, score, risk
  engine/     pipeline
  report/     HTML reports
  testutil/   test captures
```

We looked at an MIT-licensed IPsec analyzer for design ideas and didn't reuse any code (`docs/PRIOR-ART.md`).

MIT licence.
