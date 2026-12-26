# Changelog

## 0.1.0

Initial release.

- ISAKMP codec: header, SA proposal/transform with TV and TLV attributes, key exchange, identity, nonce and vendor id payloads for exchange types 2 (identity protect) and 4 (aggressive).
- Parsing: header, payload chains, chosen SA attributes, identity fields, with strict bounds and truncation rejection.
- Probe engine: main mode and aggressive mode probes over UDP 500 with timeout and retransmission, capture result assembly (cookies, chosen proposal, KE, nonce, identity, vendor ids).
- Vendor id fingerprint table with 14 public signatures and prefix matching.
- CLI: probe, listen, build (offline hex output), parse (offline hex input) and vids commands with text and JSON output.
- Offline assertion suite of 204 checks with byte-exact packet vectors, a canned aggressive response fixture, loopback UDP retransmission tests and CLI argument tests.
