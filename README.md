# Rust crate for Netlink Netfilter Protocol

The `netlink-packet-netfilter` crate abstracts the Linux netfilter netlink
(`nfnetlink`) protocol into Rust data types. It saves callers from reading
kernel netlink headers while integrating with
[`netlink-packet-core`][core] and `netlink-proto`.

The crate provides typed modules for the implemented netfilter subsystems:

- `acct`: netfilter accounting objects and counters.
- `conntrack`: connection tracking messages and attributes, similar to the
  `conntrack` tool.
- `conntrack_expectation`: connection tracking expectations.
- `conntrack_helper`: connection tracking helper and expectation-policy
  configuration.
- `conntrack_timeout`: connection tracking timeout policies.
- `hook`: netfilter hook inspection.
- `ipset`: ipset commands, sets, and elements.
- `nflog`: NFLOG configuration and logged packet messages.
- `nftables`: tables, chains, rules, sets, set elements, generations, the
  common expression families used by `nft`, and typed stateful object data.
- `nft_compat`: xtables match/target compatibility queries.
- `osf`: OS fingerprint add and remove messages.
- `queue`: NFQUEUE packets, verdicts, batches, and configuration.
- `control`: nfnetlink control and batch framing messages.

`NfSubsystem` recognizes all current kernel subsystem IDs. Unknown
subsystems retain their full message type and raw payload.

## Feature flags

Each typed subsystem has a Cargo feature of the same name: `acct`, `control`,
`conntrack`, `conntrack-expectation`, `conntrack-helper`,
`conntrack-timeout`, `hook`, `ipset`, `nflog`, `nft-compat`, `nftables`,
`osf`, and `queue`. The default `all` feature enables every module and
preserves the pre-feature-gate API. Disabled subsystems remain available as opaque
`NfMessageInner::Other` payloads. `conntrack-expectation` enables `conntrack`
for tuple types. `nflog` enables `conntrack` and `nftables` because its packet
attributes reuse conntrack attribute and nftables hook-number types. `queue`
enables `conntrack` and `conntrack-expectation` for the conntrack attributes
embedded in queued packets.

## Protocol encoding

Every netfilter netlink message starts with a 4-byte `nfgenmsg` header
(`NfHeader`) containing the protocol family, version, and 16-bit resource ID.
The netlink message type is encoded as
`(subsystem << 8) | subsystem_message_type`; `NfMessage::message_type()`
returns the combined value and `NfMessage::subsystem()` returns the
`NfSubsystem`.

Unknown messages are preserved as opaque payloads rather than rejected:
unknown and known-but-unimplemented subsystems are stored as
`NfMessageInner::Other(DefaultMessage)`, while unknown message types inside a
typed subsystem are stored as `Other(NfDefaultMessage)`.
Unknown attributes are stored as `Other(DefaultNla)`.

Typed attribute lists use `NfNlaList`, which retains each raw NLA type word.
Nested nftables data attributes use `NfNla<NfDataAttribute>` so the inner
`NFTA_DATA_*` type word is retained as well. Parsing and re-emitting an
unmodified captured message is byte-exact, including the presence or absence
of flags such as `NLA_F_NESTED`.

Newly constructed nftables nested attributes follow the kernel dump
convention and are emitted without `NLA_F_NESTED`. Geneve tunnel options are
the exception: the kernel parses them with `nla_parse_nested()`, which
requires the flag, even though the kernel dump omits it. `NfNlaList` provides
strict and legacy parsing modes: strict mode requires the raw
`NLA_F_NESTED` flag to match the canonical constructor form, while legacy
mode accepts both the kernel dump and userspace request conventions. The
default `parse` methods remain legacy because some kernel replies still set
`NLA_F_NESTED`. See the crate documentation for details and examples.

## Development

- Please use `git commit --signoff` to append a `Signed-off-by` trailer to the
  commit message.
- For new source files, append `// SPDX-License-Identifier: MIT` at the
  beginning.
- No panic is allowed; use `Result` instead of `unwrap()` or `expect()` in
  library code.
- Please run `cargo fmt` and `cargo clippy` before creating a pull request.
- All public structs/enums should be decorated with `#[non_exhaustive]` to
  preserve API backwards compatibility unless explicitly approved by a
  maintainer.
- Unknown netlink attributes should be stored in `Other(DefaultNla)` instead
  of breaking decoding.
- Please add unit tests covering serialization and deserialization of changed
  netlink messages and attributes. Prefer real nlmon captures and assert that
  re-emitted bytes equal the captured bytes. To capture raw netlink bytes,
  use `nlmon` and `tcpdump` (or Wireshark):

```bash
sudo modprobe nlmon
sudo ip link add nlmon0 type nlmon
sudo ip link set nlmon0 up
sudo tcpdump -i nlmon0 -w netlink_capture.pcap
# Run the netfilter operation to capture, for example:
#   sudo nft list ruleset
#   sudo nft monitor trace
# Then inspect the NETLINK_NETFILTER packets with Wireshark or tcpdump.
```

[core]: https://docs.rs/netlink-packet-core
