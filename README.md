# sopsproof

[Try the examples](https://a-kash-singh.github.io/sopsproof/)

Checks a repository that uses [SOPS](https://github.com/getsops/sops), without any key.

SOPS tells you that something is wrong when you decrypt, and only if you have the key. It does not tell you that a file
was never encrypted, that a person you removed can still read the secrets, or that a rule in `.sops.yaml` matches nothing.
sopsproof reads the files as they are and says that. It decrypts nothing, needs no network and never prints a value.

```
$ sopsproof check

ERROR [unused-rule] .sops.yaml:9
  rule 2: path_regex `prod/*.yaml` matches no file
  This looks like a file pattern, but it is a regular expression. To match prod/x.yaml, write `prod/[^/]*\.yaml$`.

ERROR [not-encrypted] secrets/api.yaml
  it is not encrypted, but 2 of the 3 files that rule 1 in .sops.yaml matches are
  Run `sops encrypt -i secrets/api.yaml`, or make the path_regex narrower.

ERROR [old-keys] secrets/db.yaml
  its keys differ from rule 1 in .sops.yaml: bob (age167v42drmt...j4gjfq5ljv4h) can still read it and web1 (age1klqm5trnc...9r5zx5kht7lk) can not read it yet
  Run `sops updatekeys secrets/db.yaml`. Then run `sops rotate -i secrets/db.yaml` and change the secrets: old versions stay readable for a removed key.

ERROR [plain-value] secrets/mail.yaml:1
  `user` is not encrypted, but the file says it is. sops can not decrypt this file
  Someone edited it without sops. Take the value out, add it again with `sops edit`, and change the secret if this was pushed.

4 errors, 0 warnings in 2 encrypted files
```

The exit code is 1 when there is an error.

## Use

```
pipx install git+https://github.com/a-kash-singh/sopsproof

sopsproof check                    # the whole repository
sopsproof check secrets/db.yaml    # only what concerns these files
sopsproof who                      # every key, and how many files it can read
sopsproof who bob                  # what one key can read: a name from .sops.yaml, an age recipient or a PGP fingerprint
```

Before you deploy a machine, check that it can read its secrets. An SSH host key works as well, it is converted like
`ssh-to-age` does. The exit code is 1 when it can not read one of the files:

```
sopsproof who /etc/ssh/ssh_host_ed25519_key.pub secrets/web1.yaml secrets/common.yaml
```

As a pre-commit hook:

```yaml
repos:
  - repo: https://github.com/a-kash-singh/sopsproof
    rev: main
    hooks:
      - id: sopsproof
```

In GitHub Actions, where it marks the lines in the pull request:

```yaml
      - uses: actions/checkout@v7
      - uses: a-kash-singh/sopsproof@main
```

## What it finds

| Code | Meaning |
|---|---|
| `not-encrypted` | a file that should be encrypted is not: its name says so, most files of the rule are, or it is a Kubernetes Secret |
| `plain-value` | a value was written into an encrypted file by hand, so sops refuses the file |
| `stays-encrypted` | the sops block or a key name was changed by hand, so sops refuses the file |
| `metadata`, `conflict` | the sops block is missing or damaged, or the file has git conflict markers |
| `old-keys` | the keys in the file are not the ones in `.sops.yaml`: who can still read it, and who can not read it yet |
| `old-settings` | the file encrypts other values than `.sops.yaml` says |
| `clear-secret` | a value that looks like a secret is readable, because `encrypted_regex` or a suffix does not cover it |
| `no-rule` | no rule matches an encrypted file |
| `unused-rule` | a rule matches no file |
| `config` | what sops refuses in `.sops.yaml`, and what it silently ignores: misspelled settings, keys next to `key_groups`, rules below a general one |
| `private-key` | a private age or PGP key is in the repository |

Accept a finding with a comment in `.sops.yaml`: `# sopsproof: allow clear-secret apps/demo/*`.

## How it was checked

- The tests run the real sops next to it: for random documents and settings, it agrees on which values are encrypted, and
  for each type of file, on whether sops can decrypt it.
- In 217 public repositories, `old-keys` and `no-rule` were compared with what `sops updatekeys` says, for the 1,397 files
  that have one `.sops.yaml` above them that sops accepts. They agree for 1,396. The other one only differs in a threshold that has no effect.

## Limits

- It can not check the mac, so a change to a value that is not encrypted, made by hand, is not seen.
- Settings that select values by comment are read, but the values of such files are not checked.
- With several `.sops.yaml` files, sops takes the one nearest to where you run it. A file is accepted if it agrees with any
  of them above it.
- `not-encrypted` and `clear-secret` look at names, so they can be wrong in both directions.

MIT license.
