# openshift-5-ledger-observer

Stateless observer that generates [openshift-5-ledger](https://github.com/danifernandezs/openshift-5-ledger): it discovers OpenShift 5 releases, fetches Red Hat signing keys, signatures and image digests, verifies them offline, and records everything with provenance.

It runs as a Docker container: clones the ledger, observes the upstream, writes only what is new, and pushes through a GitHub App. It keeps no state between runs.

## How a run works

`run.sh` executes the steps in order, each one logging to its own file:

| Step | Script | Writes into the ledger |
|---|---|---|
| 0 | `00_channels.py`, `00_app_token.py` | nothing: resolves channel patterns against the official channel list; obtains the App's installation token and bot identity |
| 1 | `01_releases.py` | `releases/<version>/<arch>.json`: every release image of the observed channels, for the signed architectures |
| 2 | `02_keys.py` | `keys/<hex>.json`: the keys Red Hat signs with, read from the release image, the signatures and the published key file |
| 3 | `03_signatures.py` | `signatures/<hex>.json` and `artifacts/<hex>.json`: cosign and GPG signatures of the recorded releases, verified with the keys already in the ledger, plus the raw material as served |
| 4 | `04_cycle.py` | `cycles/YYYY/MM/DD/<HHMMSS>.json`: what the run queried and saw, what it added, counters, alerts, and the hash of the previous cycle |

Rules the observer follows:

- **Append-only.** Existing records are never rewritten: identical content is a no-op, different content is an error. Record names are the SHA-256 of their content.
- **Fail closed.** A signature whose key is not in the ledger, or a missing verification tool (`cosign`, `gpg`), is an error and nothing is written for it. A check that runs and fails is a fact and is recorded as such.
- **Only observed facts.** Every field comes from something read during the run; nothing is assumed. Roles of a key, for example, list only uses seen in the evidence.
- **A failing run is still recorded.** A step that fails does not abort the run: its error becomes an alert in the cycle record, and the exit status is non-zero.
- **Always a cycle.** A run that finds nothing new still commits its cycle, as proof that it ran and of what it saw.

## Repository layout

```
common/        shared code: HTTP client, registry v2 client, Cincinnati graph, release image reader,
               key and signature builders, ledger writer (validation + append-only rule), external tools
scripts/       one script per step (see table), thin wrappers over common/
run.sh         the order of the steps, the commit and the push
Dockerfile     pinned base image and pinned cosign; everything else from requirements.txt
requirements.txt   runtime dependencies, pinned
pyproject.toml     development tooling (ruff, mypy)
```

## Running the scripts by hand

Every script takes `--ledger <clone>` and supports `--dry-run`:

```bash
pip install -r requirements.txt          # needs Python >= 3.12, git, gpg and cosign in PATH
python scripts/01_releases.py --ledger /path/to/ledger --channel stable-5.0 --dry-run
python scripts/02_keys.py     --ledger /path/to/ledger --channel stable-5.0 --dry-run
python scripts/03_signatures.py --ledger /path/to/ledger --dry-run
python scripts/04_cycle.py    --ledger /path/to/ledger --started-at 2026-12-28T12:00:00Z --dry-run
```

Exit status: `0` success, `1` error (nothing partial is left behind), `2` usage error in `run.sh`.

## Running the container

```bash
docker build --build-arg OBSERVER_VERSION="$(git describe --tags --always)" -t o5l-observer .
mkdir -p ledger
docker run --rm --env-file o5l.env -v "$PWD/ledger:/ledger" -v "$PWD/secrets:/secrets:ro" o5l-observer
```

The mounted `ledger/` directory is cloned on the first run and fast-forwarded afterwards; the container runs as an unprivileged user, so that directory must be writable by uid 1000. Secrets are mounted read-only and never stored.

### Configuration (environment variables)

| Variable | Purpose | Default |
|---|---|---|
| `LEDGER` | working directory holding the ledger clone | `/ledger` |
| `LEDGER_GIT_URL` | repository to clone when `LEDGER` is empty | required on the first run |
| `CHANNELS` | space-separated channel names or glob patterns, resolved on every run against the official channel list | `stable-5.* eus-5.*` |
| `ARCHS` | space-separated architectures to record | `amd64 arm64 s390x ppc64le` |
| `PULL_SECRET_FILE` | pull secret file (only for private repositories) | none |
| `LOG_DIR` | where the step logs go | `/tmp/observer-logs` |
| `OBSERVER_VERSION` | version recorded in the cycle | baked at build time |
| `GITHUB_APP_ID`, `GITHUB_APP_INSTALLATION_ID`, `GITHUB_APP_PRIVATE_KEY_FILE` | GitHub App: the run obtains an installation token to push, and commits are attributed to the App's bot | none |
| `GITHUB_TOKEN` | fixed token for the HTTPS push (overrides the App) | none |
| `GIT_USER_NAME`, `GIT_USER_EMAIL` | commit identity (defaults to the App's bot when the App is configured) | `observer` |
| `SSH_SIGNING_KEY_FILE` | private key to sign commits | none |
| `SKIP_PUSH` | `1` commits without pushing (local testing) | `0` |

### Scheduling

Scheduling belongs to the host (cron, systemd timer, or any scheduler): one `docker run` per execution. Runs must not overlap; `run.sh` itself does not lock.

## Development

```bash
ruff check common scripts && ruff format --check common scripts
mypy
```

The shared modules take an injectable network function, so the graph and registry code can be exercised against recorded responses without touching the network.

## License

Licensed under the [Apache License, Version 2.0](https://www.apache.org/licenses/LICENSE-2.0).
See [LICENSE](LICENSE) for the full text.
