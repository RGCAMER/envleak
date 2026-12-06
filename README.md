# envleak

**A secret you commit is a secret you have to rotate. This finds it in your files, in your staged changes, and in every commit you already pushed, then blocks the next one.**

[![CI](https://github.com/RGCAMER/envleak/actions/workflows/ci.yml/badge.svg)](https://github.com/RGCAMER/envleak/actions/workflows/ci.yml)
[![Python 3.8+](https://img.shields.io/badge/python-3.8%2B-blue.svg)](https://www.python.org/downloads/)
[![Zero dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](#why-zero-dependencies)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

Every repo has one file with a real key in it. It is usually a settings file someone copied from a laptop, it is usually in a commit from six months ago, and nobody notices until the key shows up in a scraper's database.

`envleak` checks three places in one command:

- **The working tree**, respecting `.gitignore`, so `node_modules` is not scanned and your `.env` still is.
- **The staged diff**, so a pre-commit hook can stop the commit before it exists.
- **The full git history**, because deleting the line in a later commit does not delete it from the repo.

## Quick start

```bash
pipx install git+https://github.com/RGCAMER/envleak.git
envleak                      # scan the current folder
envleak --history            # scan every commit, including deleted files
envleak hook install         # block the next commit that adds a secret
```

From a clone, no install:

```bash
git clone https://github.com/RGCAMER/envleak.git
cd envleak
python3 -m envleak examples
```

Output for [`examples/`](examples):

```text
envleak 0.1.0: 2 file(s) scanned, 3 finding(s)

  error   EL001 leaky_settings.py:4  aws-access-key
          found: AKIA...P5VW
          fix:   Rotate the key in IAM, then load it from the environment.
          id:    0017286842e71104
  error   EL002 leaky_settings.py:5  github-token
          found: ghp_...Ef2G
          fix:   Revoke the token on GitHub, then pass it through the environment.
          id:    1a2e9522c60a7b9f
  warning EL009 leaky_settings.py:6  jwt
          found: eyJh...sR8U
          fix:   Tokens expire, but a leaked one is still a session; revoke it.
          id:    a4fd3ce87b2f27f0

2 error(s), 1 warning(s), 0 info
```

Exit code is `1` when a finding at or above `--fail-on` (default: `error`) is present, so it drops into CI unchanged.

## The hook

```bash
envleak hook install
```

```text
envleak: installed /your/repo/.git/hooks/pre-commit
```

From then on, `git commit` scans only what the commit adds and refuses on a real secret. It is a plain shell hook, it does not overwrite a hook you already have (it stops and tells you, unless you pass `--force`), and `envleak hook uninstall` removes it.

## What it finds

| Rule | Severity | What |
| --- | --- | --- |
| `EL001` | error | AWS access key id |
| `EL002` | error | GitHub token (`ghp_`, `gho_`, `ghs_`, `ghu_`, `ghr_`) |
| `EL003` | error | GitHub fine-grained token |
| `EL004` | error | Slack token |
| `EL005` | error | Stripe secret key |
| `EL006` | error | OpenAI-style API key |
| `EL007` | error | Google API key |
| `EL008` | error | Private key block |
| `EL009` | warning | JSON web token |
| `EL010` | error | SendGrid key |
| `EL011` | warning | Twilio key |
| `EL100` | warning | Credential-named assignment (`api_key = ...`) whose value looks generated: entropy of 3.5 bits per character or more, 16+ characters, mixed letters and digits |

Placeholders are skipped: `${API_KEY}`, `<your-key>`, `changeme`, `example`, `xxxx` and friends never fire. Values are always masked in output (`ghp_...Ef2G`), so the tool itself does not leak what it finds into a CI log.

## Baselines: adopt it without going red

Real repos contain fixtures full of fake keys. This repo does, in `examples/`. Accept what is already there, then fail only on new leaks:

```bash
envleak --update-baseline     # writes .envleakignore with a fingerprint per finding
envleak                       # now only new findings fail the build
```

Fingerprints are `sha256(rule + path + value)`, so they survive line moves and stay stable across machines.

## CI

```yaml
- name: No secrets
  run: |
    pip install git+https://github.com/RGCAMER/envleak.git
    envleak --history --fail-on error
```

`--sarif` output works with GitHub code scanning:

```yaml
- run: envleak --sarif > envleak.sarif
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: envleak.sarif
```

## Usage

```bash
envleak                       # working tree
envleak path/to/repo          # somewhere else
envleak --staged              # only what is staged (what the hook runs)
envleak --history             # every commit, every branch
envleak --history --since 2026-01-01
envleak --json                # machine readable, with fingerprints
envleak --sarif
envleak --fail-on warning     # stricter
envleak --fail-on never       # report only
envleak --list-rules
```

## Honest scope

`envleak` is a small, zero-dependency scanner for one repo. It is not gitleaks or trufflehog: it has a dozen curated patterns plus an entropy check, not hundreds of provider rules, and it does not verify a key against the provider's API. What it gives you is a single file you can read in five minutes, a hook that works on a laptop with no toolchain, and history scanning that does not need a service.

If you need provider verification, custom rules at scale, or an allowlist review workflow, use one of the bigger scanners. If you want the leak stopped before the commit on a normal project, this is enough.

## Why zero dependencies

Security tooling that pulls in a dependency tree cannot be audited quickly and breaks in air-gapped CI. `envleak` is standard library only: `python3 -m envleak` works anywhere git does.

## Tests

```bash
python3 -m unittest discover -s tests -t . -v
```

44 tests: pattern and entropy rules, the `.gitignore` matcher, tree/staged/history scanning against real temporary git repos, the baseline, the hook installer, and the CLI contract including exit codes and SARIF. CI runs them on Linux, macOS and Windows across Python 3.8, 3.10 and 3.12.

## License

MIT. See [LICENSE](LICENSE).
