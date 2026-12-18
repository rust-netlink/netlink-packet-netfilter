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

## Must fix before rc1

### 1. Decide the future of raw nftables message variants

The following variants currently expose `Vec<DefaultNla>` as their permanent
payload type:

- `NfTablesMessage::Trace`
- `NfTablesMessage::NewObject`
- `NfTablesMessage::GetObject`
- `NfTablesMessage::DeleteObject`
- `NfTablesMessage::NewFlowTable`
- `NfTablesMessage::GetFlowTable`
- `NfTablesMessage::DeleteFlowTable`

See [`src/nftables/message.rs`](src/nftables/message.rs#L35).

Changing one of these variants later to a typed object or flow-table message
would break downstream code even though the enum is non-exhaustive. Either:

- Commit to these variants remaining opaque for the lifetime of 1.x, or
- Replace them with the opaque `DefaultMessage` representation before rc1.

The second option allows typed variants to be added later without changing
the payload type of an existing variant.

## Naming decisions to make before freezing

### Remaining acronym and terminology decisions

The route crate generally uses Rust-style acronym casing. The netfilter API
still exposes these remaining names:

- `TimeStamp` instead of `Timestamp`
- `NfTables*` instead of `Nftables*`
- `ULog*` instead of `Ulog*`

The public `none` module and `NetfilterSubsystem::None` are also misleading.
Subsystem zero carries nfnetlink control and batch messages, so `control`
would describe the behavior more accurately.

These naming choices are partly stylistic and need an explicit maintainer
decision. If they are desired, rc1 is the last low-cost release for making
them.

## Release and documentation readiness

The package metadata and published documentation are not ready for a 1.0
release candidate:

- [`Cargo.toml`](Cargo.toml#L4) still declares version `0.4.0`.
- [`Cargo.toml`](Cargo.toml#L5) still uses Rust edition 2018. Route and core
  use edition 2021.
- The [`README.md`](README.md#L1) contains only a title.
- There are no crate-level docs in [`src/lib.rs`](src/lib.rs#L1).
- The [`CHANGELOG`](CHANGELOG#L1) has no `1.0.0-rc1` entry or migration notes.
- Most public modules, types, functions, and new accessors remain
  undocumented.

Before publishing, add crate-level documentation that explains the netfilter
header, subsystem/message-type encoding, module layout, unknown-message
handling, and basic emit/parse examples. Add a complete rc1 changelog covering
the core 1.0 migration and the API changes listed in this report.

Route-style message-family Cargo features would be useful for reducing binary
size, but they can be added later without a default-build source break. They
should not delay rc1.

## Validation performed

- `cargo test --all-targets`: passed, 25 tests.
- `cargo fmt --all -- --check`: passed.
- `cargo clippy --all-targets -- -D warnings`: passed.
- `cargo doc --no-deps`: passed.

The current nightly toolchain emits `uncommon_codepoints` warnings from
zerocopy-derived structs. The same warnings occur in the route crate, so they
do not appear to be caused by netfilter source identifiers. The crate
temporarily allows this lint until the rustc false positive is fixed.

## Recommended implementation order

1. Decide whether partially parsed nftables message variants remain opaque.
2. Apply any remaining naming decisions.
3. Add documentation, package metadata, and the rc1 changelog.
4. Add a downstream-style API test that constructs every public value and
   message type.
