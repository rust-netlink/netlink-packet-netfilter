# API stability review for 1.0.0-rc1

Review date: 2026-12-09

Reference API: `netlink-packet-route` `1.0.0-rc2`

## Conclusion

The crate should not be tagged or published as `1.0.0-rc1` yet. Public enum
coverage is already mostly prepared for stabilization through
`#[non_exhaustive]`, but several public representations would be costly or
impossible to improve without a breaking release after 1.0.

I recommend landing one coordinated breaking cleanup pass before freezing the
API. The priorities below are ordered by risk.

## Naming decisions to make before freezing

### Remaining acronym and terminology decisions

The route crate generally uses Rust-style acronym casing. The netfilter API
still exposes these remaining names:

- `TimeStamp` instead of `Timestamp`
- `NfTables*` instead of `Nftables*`
- `ULog*` instead of `Ulog*`

The public `none` module and `NfSubsystem::None` are also misleading.
Subsystem zero carries nfnetlink control and batch messages, so `control`
would describe the behavior more accurately.

These naming choices are partly stylistic and need an explicit maintainer
decision. If they are desired, rc1 is the last low-cost release for making
them.

## Deferred work

Route-style message-family Cargo features would be useful for reducing binary
size, but they can be added later without a default-build source break.

## Validation performed

- `cargo test --all-targets`: passed, 28 tests.
- `cargo test --doc`: passed, 2 tests.
- `cargo fmt --all -- --check`: passed.
- `cargo clippy --all-targets -- -D warnings`: passed.
- `RUSTFLAGS="-D missing_docs" cargo check --all-targets`: passed.
- `cargo doc --no-deps`: passed.

The current nightly toolchain emits `uncommon_codepoints` warnings from
zerocopy-derived structs. The same warnings occur in the route crate, so they
do not appear to be caused by netfilter source identifiers. The crate
temporarily allows this lint until the rustc false positive is fixed.

## Remaining implementation order

1. Apply any remaining naming decisions.
