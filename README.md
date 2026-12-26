# ikeprobe

IKEv1 initiator and aggressive mode PSK capture helper crafting raw ISAKMP packets for authorised VPN assessments.

ikeprobe is a small C tool that speaks just enough ISAKMP (RFC 2408/2409) to act as an IKEv1 initiator: it builds raw phase 1 packets byte by byte, sends them over UDP 500 with retransmission, parses responder replies, and prints the material an operator needs to run an offline PSK attack with a dedicated cracking tool. It does not compute any hash or keying material itself and it never tries to complete a tunnel.

## Authorised use only

ikeprobe is for authorised security testing and research. Running it against VPN endpoints you do not own or do not have explicit written permission to assess is illegal in most jurisdictions. Aggressive mode probes reveal whether a gateway accepts PSK aggressive mode and hand over the transcript (SA choice, key exchange, nonce, identity, cookies, vendor ids) used by offline PSK crackers.

## Features

- ISAKMP header and payload codec: SA/proposal/transform with TLV and TV attribute encoding (AF bit), key exchange, identity, nonce and vendor id payloads, identity protect (2) and aggressive (4) exchange types.
- Main mode identity probe: send an SA proposal set, read the chosen encryption/hash/authentication/DH group attributes from the responder SA.
- Aggressive mode probe: send SA + key exchange + user FQDN identity (`victim@target` by default), extract SA, KE, nonce, identity and vendor id payloads from the reply.
- Vendor fingerprinting: 14 known vendor id signatures (Cisco Unity, Cisco VPN Concentrator, CheckPoint Firewall-1, Nortel Contivity, Microsoft Windows Oakley, strongSwan, FreeS/WAN/OpenSWAN/Libreswan family, RFC 3947 NAT traversal, NAT-T drafts, IKE fragmentation, DPD) matched by byte prefix, based on the public ike-scan vendor id table.
- UDP 500 transport with per-attempt timeout and retransmission (default 2 retries), configurable port and timeout.
- Offline packet workshop: `build` prints raw packets as hex with fixed cookies/KE for reproducibility, `parse` decodes a hex capture back into a payload summary, both without touching the network.
- Text and JSON output for probes and capture summaries.

## Build

```bash
make
make check
```

`make check` builds the `ikeprobe` binary and the `runtests` suite (204 offline checks) and runs the suite. The suite uses loopback UDP sockets only for the retransmission and probe-run tests; everything else is pure byte-level testing. CI runs the same checks plus an ASan/UBSan build.

## Usage

### probe

```bash
ikeprobe probe --host 203.0.113.10 [--mode main|aggressive] [--proposal 3des,sha1,group2] \
               [--id victim@target] [--idtype auto|ipv4|fqdn|userfqdn] \
               [-p 500] [-t 2000] [--retries 2] [--json]
```

- `--mode main` sends an SA-only identity protect exchange and reports the chosen proposal attributes.
- `--mode aggressive` (default) sends SA + KE + identity and reports the full capture: chosen proposal, key exchange bytes, responder nonce, responder identity, cookies and matched vendor ids.
- `--proposal` accepts comma separated tokens: `des`, `3des`, `aes`, `md5`, `sha1`, `psk`, `sig`, `group1`, `group2`, `group5`, `group14`. Defaults to `3des,sha1,psk,group2`.
- `--id` is the initiator identity; a value containing `@` is sent as ID type 3 (user FQDN), otherwise type 2 (FQDN). `--idtype ipv4` sends a dotted quad as ID type 1 with protocol 17 port 500.
- Cookies and key exchange bytes are random per run (read from `/dev/urandom`).

Text output example (fields depend on the responder):

```
target: 203.0.113.10
mode: aggressive
status: ok
attempts: 1
initiator cookie: 0102030405060708
responder cookie: a1b2c3d4e5f60718
chosen proposal: encryption=3des hash=sha1 authentication=psk group=modp1024
key exchange: 16 bytes 4444...
nonce: 16 bytes 5555...
identity: ipv4 192.168.0.1
vendor ids:
  0: Cisco Unity 12f5f28c457168a9702d9fe274cc0100
  1: RFC 3947 NAT traversal 4a131c81070358455c5728f20e95452f
note: capture material supports offline psk processing; no psk hash is computed
```

Exit codes: `0` response received, `1` no response after all retries, `2` network or parse error.

### listen

```bash
ikeprobe listen [-p 500] [--duration 10] [--json]
```

Binds a UDP port and prints a payload-level summary of every ISAKMP packet received during the window. Binding port 500 requires privileges; use `-p 5500` for unprivileged testing. This is useful to watch how a client or gateway reacts to crafted traffic you generate with `build`.

### build

```bash
ikeprobe build --mode aggressive --id victim@target --spip 0102030405060708 \
               [--cookie hex] [--ke hex] [--proposal 3des,sha1,psk,group2]
```

Prints the raw packet as one line of hex. `--spip` sets the 8 byte phase 1 SPI (the initiator cookie); `--ke` fixes the key exchange bytes. Fixed inputs make output byte-reproducible, which is what the test suite asserts. `--mode main` builds an SA-only identity protect packet.

### parse

```bash
ikeprobe parse -f packet.hex [--json]
```

Reads a hex string (whitespace tolerated) from a file and prints the ISAKMP header fields, the payload chain with lengths and any matched vendor ids.

### vids

```bash
ikeprobe vids
```

Prints the built-in vendor id signature table.

## Honest limitations

- Aggressive mode message 1 carries SA, KE and ID only (RFC 2409); the initiator nonce belongs to message 3, which would require DH and PRF computation ikeprobe deliberately does not implement. The capture output (cookies, KE, responder nonce, identity) is the input set for offline PSK tools; ikeprobe prints those bytes and stops there.
- The key exchange payload is random filler, not a real MODP public value. Real PSK cracking needs a genuine DH exchange; use the capture against responders that reply regardless, or wire your own KE bytes in with `--ke`.
- The SA parser reads the first proposal/transform (the common responder shape) and both TV and TLV attributes including life duration.
- Vendor id matching is prefix based on public signatures and can mislabel truncated or exotic VIDs; unknown ids print as raw bytes.

## Layout

```
src/isakmp.h    isakmp types and codec api
src/isakmp.c    header, sa and payload encoding, value name tables
src/isakmpread.c header, payload chain, sa and identity parsing
src/probe.h     probe types and api
src/probe.c     vendor fingerprints, udp transport, retransmit exchange
src/proberun.c  packet builders and probe run result assembly
src/output.h    output api
src/output.c    text and json renderers
src/cli.h       cli helper api
src/cli.c       hex, proposal, identity and packet argument helpers
src/commands.h  command entry points
src/commands.c  probe listen build parse vids commands
src/main.c      usage and dispatch
tests/          offline assertion suite (packets, parse, transport, output, cliargs)
```

## Tests

```bash
make check
make clean && make check CFLAGS="-std=c11 -Wall -Wextra -Werror -O1 -fsanitize=address,undefined"
```

The suite covers exact byte vectors for the header, SA attribute encoding (TV and TLV), the full 113 byte aggressive message and the 72 byte main mode message; a canned aggressive response fixture parsed payload by payload; truncated and malformed input rejection; vendor table uniqueness and matching; loopback UDP retransmission (responder answers on the second attempt, attempts counted) and timeout exhaustion; and the CLI build/parse/argument paths including JSON shapes.

## Scope

ikeprobe is for authorised security testing and research. Only use it against systems you own or are explicitly permitted to assess.

## License

MIT, see [LICENSE](LICENSE).
