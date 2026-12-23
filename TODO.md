# TODO

## Wire fidelity

- Add explicit strict and legacy parsing modes for `NLA_F_NESTED`. Modern
  parsers using `nla_parse_nested()` require the flag, while legacy parsers
  using `nla_parse_nested_deprecated()` accept both forms.
