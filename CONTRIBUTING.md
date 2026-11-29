# Contributing

Thanks for your interest. The project is at v0.1; feedback on metric
definitions, ground truth and related work is most useful right now.

- Base contributions on public material and general knowledge only. Do not
  include private code, internal policies or data from any organization.
- Do not add third-party code, rules or datasets to the repository. Add a
  download spec with a checksum under `specs/datasets/` instead.
- Tests must run offline with local fixtures only (`uv run pytest`). Network
  steps (`cpb fetch ...`) stay out of tests.
- Keep outputs deterministic: the same inputs must give byte-identical
  `scores.json` and `report.md`.
- When behaviour differs from DESIGN.md, change DESIGN.md in the same pull
  request and mark what is implemented.
- Commit messages: imperative subject line (~50 chars), blank line, body that
  says what changed and why. No e-mail addresses in messages or trailers.
