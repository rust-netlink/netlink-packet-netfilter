# API stability review for 1.0.0-rc1

Review date: 2026-12-09

Reference API: `netlink-packet-route` `1.0.0-rc2`

## Conclusion

All API stability decisions required before `1.0.0-rc1` have been resolved.
The crate is ready to be tagged and published as `1.0.0-rc1`.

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
