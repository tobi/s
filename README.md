# s — encrypted env store

Your agent doesn't need to see your secrets. `s` encrypts secrets with a password, injects them into subprocesses at runtime, and scrubs them from output. The agent orchestrates; `s` handles the secrets.

```bash
# Agent writes this:
s API_KEY -- curl -H "Authorization: Bearer $API_KEY" https://api.example.com

# Agent sees: response with [REDACTED] where the key was
# What ran: curl with the real key injected
```

## Setup

```bash
s init                          # creates .senv, ignores it, installs pre-commit hook
s init --git                    # opt in to tracking the encrypted .senv
s set API_KEY                   # interactive (masked input: ****)
s set DB_URL --stdin            # piped
```

`.senv` contains encrypted blobs and may be committed as long as its encryption
key is kept private. `s init` ignores it by default; remove the generated
`.gitignore` entry or initialize with `s init --git` when you intentionally want
the encrypted store in Git. Never commit or share the encryption key.

## Managing secrets

```bash
s set <NAME>                    # add/update (interactive, masked)
s set <NAME> --stdin            # add/update (piped)
s get <NAME>                    # show value (refuses without TTY)
s rm <NAME>                     # delete
s list                          # list names ([REDACTED] values)
```

## Running commands

```bash
s API_KEY -- curl https://...                    # specific secrets
s API_KEY DB_URL -- ./deploy.sh                  # multiple secrets
s 'CRABBOX_*' -- crabbox                         # wildcard over stored names
s --all -- ./deploy.sh                           # ALL secrets (explicit)
s -- ./build.sh                                  # no secrets injected
```

Secrets are injected as env vars. Output is scrubbed — any secret value replaced
with `[REDACTED]`. Injecting **all** secrets is never the default: name the keys
you need, use a quoted `*` / `?` glob (`CRABBOX_*`), or opt in with `--all`.

Scrubbing is verbatim-only: it catches the secret as written, not transformed
copies (base64, URL-encoding, etc.). It's a strong guardrail, not a guarantee.

## Domain-scoped curl

`s curl` delegates to the installed `curl`, but supplies secrets only through
headers configured for the request domain. Store the secret, then configure the
domain:

```bash
printf '%s' "$OPENAI_API_KEY" | s set OPENAI_API_KEY --stdin

s configure api.openai.com \
  --header 'Authorization: Bearer $OPENAI_API_KEY'

# The agent only needs the URL. It never handles the header or secret.
s curl https://api.openai.com/v1/models
```

Domains are top-level policy keys, separate from encrypted keys:

```yaml
keys:
  OPENAI_API_KEY: s2:<encrypted>
domains:
  api.openai.com:
    headers:
      Authorization: Bearer $OPENAI_API_KEY
  uploads.example.com:
    headers:
      X-API-Key: $OPENAI_API_KEY
```

This lets the same key use different headers at different addresses. Repeat
`--header` to add headers to a domain. `s configure <DOMAIN> --clear-headers`
removes that domain policy.

Domains may be exact or wildcard subdomains. `*.example.com` matches
`api.example.com` and `deep.api.example.com`, but not the `example.com` apex.

Known `$KEY` and `${KEY}` placeholders in ordinary curl option values are also
substituted when a matching domain header authorizes that key:

```bash
s curl -H 'X-API-Key: $VENDOR_KEY' --data '{"query":"status"}' \
  https://api.vendor.example/v1
```

The real secret is never placed in curl's argv or environment. `s` gives curl an
unlinked `0600` config file through an inherited descriptor, then scrubs curl's
stdout and stderr. Credentialed requests require HTTPS; `localhost`,
`*.localhost`, and loopback IPs may use HTTP. To prevent bypasses, credentialed
requests reject redirects, `--insecure`, `--next`, external curl config files,
and output/trace files. Split multi-domain requests into separate `s curl`
invocations.

Domain names and header templates are plaintext policy metadata in `.senv`;
secret values remain encrypted.

## Inline / shebang mode

Scripts can declare their own secret dependencies in the shebang, so callers and agents do not need to remember to wrap them with `s`:

```bash
#!/usr/bin/env -S s TOOL_GATEWAY_TOKEN -- bash
curl -H "Authorization: Bearer $TOOL_GATEWAY_TOKEN" https://example.com
```

Multiple secrets work the same way:

```bash
#!/usr/bin/env -S s SCRAPECREATORS_API_KEY X_BEARER_TOKEN -- bun
console.log(process.env.SCRAPECREATORS_API_KEY ? "ready" : "missing")
```

On systems where `s` has a stable absolute path, direct shebangs work too:

```bash
#!/usr/local/bin/s API_KEY -- python3
import os
print("API_KEY is present" if os.environ.get("API_KEY") else "missing")
```

This is equivalent to running `s KEY [KEY...] -- <interpreter> <script> ...`: the named secrets are injected into the interpreter process and scrubbed from stdout/stderr. The script's arguments are preserved.

Operational notes:

- The process still needs the password via `S_KEY`, `S_KEY="!command"`, or an interactive prompt.
- `s` reads `.senv` from the current working directory. Run tools from the repo/workspace that owns the `.senv`, or have a wrapper `cd` there first.
- Prefer shebang mode for committed tools: the tool declares what it needs, while callers simply run `bin/tool ...`.

## Import / Export

```bash
s import .env                   # import from .env file
s import --stdin                # import KEY=VALUE lines from stdin
s import --from-env             # import all env vars
s import --from-env API_KEY     # import specific env var
s export                        # export as KEY=VALUE (refuses without TTY)
s export --file .env            # export to file (refuses without TTY)
```

## History & Rollback

Last 2 versions kept automatically when you update a secret.

```bash
s history API_KEY               # show versions
s rollback API_KEY --to 1       # restore previous version
```

## Scanning for leaks

```bash
s scan                          # scan all git-tracked files
s scan --staged                 # scan only staged files (used by pre-commit hook)
```

Checks actual secret values — no regex, no false positives.

`s init` installs a pre-commit hook that runs `s scan --staged` automatically.

## Store location

`s` is local-only: it uses `./.senv` in the current directory. There is no
global store and no fallback to `~/.config`. Without a `.senv` in the current
directory, `s` asks you to run `s init`.

To point at a specific store explicitly (for example, a service that runs
from another directory), set `S_FILE` to its path. `S_FILE` replaces `./.senv`
for reads, writes and `s init`.

## Password

The encryption password is resolved in order:

1. `S_KEY` env var — the password directly
2. `S_KEY="!command"` — execute command (e.g. `!security find-generic-password -s s-secrets -w`)
3. TTY prompt — fallback if interactive

## Agent safety

- `s get` and `s export` **refuse without a TTY** — prevents secrets leaking into agent context
- `s list` only shows names with `[REDACTED]`
- `s KEY -- cmd` / `s 'KEY*' -- cmd` / `s --all -- cmd` inject secrets but scrub stdout, stderr, and PTY output
- `s curl` works without a TTY, restricts credentials to configured domains, keeps them out of argv/environment, and scrubs responses
- `s --skill` prints concise agent instructions for exec, shebang scripts, and domain-scoped curl
- Dangerous loader/interpreter names such as `LD_PRELOAD`, `DYLD_*`, `PATH`, and `S_KEY` are rejected on import/set and never injected
- Pre-commit hook blocks committing leaked secret values

## How it works

- Each secret is independently encrypted with ChaCha20-Poly1305
- Keys are derived with **Argon2id** (memory-hard) from the password and a random per-value salt
- `.senv` stores encrypted values plus plaintext curl domains/header templates and is written with `0600` permissions
- New stores are added to `.gitignore` by default; `s init --git` opts in to tracking
- Older stores remain decryptable; writes upgrade legacy blobs to the current authenticated format
- The master password (`S_KEY`) is stripped from injected subprocess environments
- No daemon, no network, no SSH keys, no keychain dependency

## SecretSpec provider

`s` implements the [SecretSpec](https://secretspec.dev/) external provider protocol
(`secretspec.provider/1`, SecretSpec 0.21+). Register `s` once:

```bash
s provider register             # writes s.secretspec.json in SecretSpec's providers.d
```

Then use `s://` (or a custom file path such as `s://.senv.prod` or `s:///abs/path/.senv`)
in `secretspec.toml` or via `--provider`:

```bash
secretspec set --provider s:// API_KEY
secretspec run --provider s:// -- ./app
secretspec init --from s://
```

In provider mode:

- Store paths are resolved strictly from the provider URI and SecretSpec's project base directory (`S_FILE` is not honored).
- Passwords can be supplied via SecretSpec's credential broker (`secretspec config provider login` or a provider alias `credentials = { password = ... }`), `S_KEY_COMMAND`, or `S_KEY`.
- Unsafe environment variable names (`PATH`, `LD_PRELOAD`, `S_KEY`, etc.) and mismatched store passwords are rejected.

## Install

Every [release](https://github.com/tobi/s/releases) ships prebuilt binaries —
statically linked musl for Linux (x86_64, aarch64), and macOS (x86_64, arm64).
No toolchain, no compile step.

```bash
# mise — recommended for dotfiles
mise use -g github:tobi/s

# cargo-binstall — fetches the same prebuilt binary, no build
cargo binstall --git https://github.com/tobi/s s

# nix flake
nix profile install github:tobi/s

# from source
cargo install --path .
```

To pin it in your dotfiles, put this in `~/.config/mise/config.toml`:

```toml
[tools]
"github:tobi/s" = "latest"   # or "0.8.0" to pin
```

Or grab a tarball directly:

```bash
gh release download -R tobi/s -p '*-x86_64-unknown-linux-musl.tar.gz' -O - \
  | tar xz -C ~/.local/bin
```

Release artifacts carry SLSA build provenance. mise verifies it automatically;
by hand: `gh attestation verify <file> --repo tobi/s`.

## Nix home-manager

```nix
{
  inputs.s.url = "github:tobi/s";
  # in modules:
  imports = [ inputs.s.homeModules.default ];
  programs.s = {
    enable = true;
    passwordCommand = "security find-generic-password -s s-secrets -w";  # macOS
  };
}
```
