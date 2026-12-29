# Contributing to scopetether

Thanks for considering a contribution. This document covers local setup, the branch and commit conventions, and how to open a pull request.

## Setup

Requirements: Node.js 22 or newer and npm.

```sh
git clone https://github.com/UjwalAKrishna/scopetether.git
cd scopetether
npm ci
```

Before opening a pull request, run the same checks CI runs:

```sh
npm run lint
npm run typecheck
npm run build
npm test
```

All four must pass. CI also runs `node test/clients.ts curl wget python3 node`, which puts real clients behind the built command.

## Branches

Branch from `develop` and use one of these prefixes, followed by a short kebab-case description:

- `feat/` for new behaviour
- `fix/` for bug fixes
- `core/` for foundational repository and tooling work
- `docs/` for documentation changes
- `chore/` for maintenance that does not change behaviour
- `refactor/` for internal restructuring without behaviour changes

Example: `fix/strip-hop-by-hop-headers`.

## Commits

Commits follow [Conventional Commits](https://www.conventionalcommits.org/):

```
<type>(<scope>): <short imperative summary>
```

- Keep each commit to one logical change.
- Use a lower-case subject with no trailing full stop.
- Add a body only when the reason for the change is not obvious from the subject.

Examples:

```
feat(scope): support a window per rule
fix(gateway): drop headers named by connection
docs(readme): document the --json flag
```

## Pull requests

- Open pull requests against `develop`, not `main`.
- Keep pull requests focused. Split unrelated changes into separate pull requests.
- Describe what changed and how you tested it. The pull request template lists the expected sections.
- Make sure CI passes on Linux, macOS and Windows before requesting review.

## Scope

scopetether restricts and records authorised testing. Scanning, fuzzing, request editing, anti-detection and CAPTCHA handling are out of scope and will not be accepted. Features outside [SPEC.md](SPEC.md) are unlikely to be accepted; open an issue before writing code.

A change to scope matching needs a test for what it must refuse, not only for what it allows. Tests use local servers only. Never point them at a system you do not own.

## Conduct

Participation in this project is governed by the [Code of Conduct](CODE_OF_CONDUCT.md).
