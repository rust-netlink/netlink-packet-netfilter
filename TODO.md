# TODO

## API coverage

- Add typed nftables trace, stateful object, flow table, reset, and destroy
  messages. These known message types currently round-trip through
  `NftablesMessage::Other`.
- Model the remaining nftables expression families, such as `ct`, `fib`,
  `hash`, `limit`, `log`, `nat`, `numgen`, `queue`, `quota`, `reject`, `rt`,
  `socket`, `synproxy`, `tproxy`, `tunnel`, and `xt`, plus stateful object
  and flow table attributes.
- Add typed modules for the named but opaque nfnetlink subsystems:
  `ConntrackExpectation`, `Queue`, `Osf`, `IpSet`, `Acct`,
  `ConntrackTimeout`, `ConntrackHelper`, `NftCompat`, and `Hook`.
- Expose family-aware standalone parsing for `NfUlogMessage` and
  `NfPacketNla`, matching `NfPacketHdr` and the nftables parsing paths.
- Decide whether to expand the abbreviated
  `NfConntrackMessage::GetCtrZero` name before API stabilization.

## Wire fidelity

- Preserve raw `NLA_F_NESTED` presence or absence on typed nested attributes.
  Kernel replies may omit the flag while the current emitters set it, so
  byte-exact round trips can fail even though semantic re-parsing succeeds.
- Define the canonical NLA flag policy for newly constructed nftables
  messages. Kernel dump paths frequently use `nla_nest_start_noflag()`, while
  userspace requests commonly set `NLA_F_NESTED`; constructors currently use
  the userspace convention.
- Add explicit strict and legacy parsing modes for `NLA_F_NESTED`. Modern
  parsers using `nla_parse_nested()` require the flag, while legacy parsers
  using `nla_parse_nested_deprecated()` accept both forms.
- Replace environment-specific addresses and interface names in older
  conntrack and nftables capture fixtures with documentation ranges and
  neutral names while keeping byte-exact round trips.
- Capture additional nlmon fixtures for nftables trace, object, flow table,
  reset, and destroy traffic, and for the remaining untyped subsystems.

## Build and compatibility

- Add `netlink-packet-route`-style Cargo feature gates for subsystem-level
  opt-in compilation.
- Run the public API and semver review again once the remaining typed message
  families are implemented.

## Testing

- Convert the remaining captured-message tests that still parse and emit
  directly without a separately constructed `expected` value. This includes
  the nftables expression, set, and compat captures, the conntrack captures
  that currently only inspect parsed fields, and the public API nlmon capture
  loop.
