# Contributing

Thanks for your interest in WP Tools for Claude Code. Bug reports, fixes and new ideas are welcome.

Please follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Before you open a pull request

- Open an issue first for anything bigger than a small fix, so we can agree on the approach.
- Keep each pull request focused on one change.
- Run the checks below and make sure they pass.
- Never include real credentials, client data or private project details in code, fixtures, examples or screenshots. Use placeholders such as `example.com`, `192.0.2.10` or `~/projects/example-game`.

## Checks

```bash
cd wp-bridge && node --test
```

Test only against WordPress sites you own or are allowed to work on.

## Style

- Everything is written in English.
- Agents and skills describe generic behaviour; project-specific rules belong in each user's own project, not here.
- Prefer small, measurable gates (a command whose output can fail) over prose instructions.

## License

By contributing you agree that your contribution is licensed under the Apache License 2.0, the license of this repository.
