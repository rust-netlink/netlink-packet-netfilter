# TODO

## API coverage

- Model the remaining nftables expression families, such as `ct`, `fib`,
  `hash`, `limit`, `log`, `nat`, `numgen`, `queue`, `quota`, `reject`, `rt`,
  `socket`, `synproxy`, `tproxy`, `tunnel`, and `xt`.
- Model the nested tunnel stateful object data key and option attributes.
- Add typed modules for the named but opaque nfnetlink subsystems:
  `ConntrackExpectation`, `Queue`, `Osf`, `IpSet`, `Acct`,
  `ConntrackTimeout`, `ConntrackHelper`, `NftCompat`, and `Hook`.
- Decide whether to expand the abbreviated
  `NfConntrackMessage::GetCtrZero` name before API stabilization.

## Wire fidelity

- Define the canonical NLA flag policy for newly constructed nftables
  messages. Kernel dump paths frequently use `nla_nest_start_noflag()`, while
  userspace requests commonly set `NLA_F_NESTED`; constructors currently use
  the userspace convention.
- Add explicit strict and legacy parsing modes for `NLA_F_NESTED`. Modern
  parsers using `nla_parse_nested()` require the flag, while legacy parsers
  using `nla_parse_nested_deprecated()` accept both forms.
- Capture additional nlmon fixtures for nftables trace, object, flow table,
  reset, and destroy traffic, and for the remaining untyped subsystems.

## Build and compatibility

- Add `netlink-packet-route`-style Cargo feature gates for subsystem-level
  opt-in compilation.
- Run the public API and semver review again once the remaining typed message
  families are implemented.
