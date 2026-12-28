"""Compares the checker with the real sops. Needs `sops` and `age-keygen` on the PATH."""
import json
import os
import random
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

import sopsproof as sp

KEYS = Path(tempfile.mkdtemp()) / "keys.txt"
ENV = {**os.environ, "SOPS_AGE_KEY_FILE": str(KEYS), "SOPS_DISABLE_VERSION_CHECK": "1"}


def new_key():
    out = subprocess.run(["age-keygen"], capture_output=True, text=True, check=True).stdout
    with KEYS.open("a") as f:
        f.write(out)
    return re.search(r"age1\w+", out)[0]


ALICE, BOB = new_key(), new_key()
RULE = "creation_rules:\n  - path_regex: ^s/.*\\.(yaml|json|env|ini|txt)$\n    age: %s\n"


def sops(root, *args, stdin=None):
    return subprocess.run(["sops", *args], cwd=root, env=ENV, capture_output=True, text=True, input=stdin)


def repo(tmp, files, encrypt=()):
    root = Path(tempfile.mkdtemp(dir=tmp))
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text)
    for name in encrypt:
        p = sops(root, "encrypt", "-i", name)
        assert p.returncode == 0, p.stderr
    return root


def codes(root):
    return {(f.level, f.code, f.file) for f in sp.check(root)[0]}


def test_formats(tmp):
    """Files of every type that sops wrote are fine, and one value put in by hand is found in all of them."""
    plain = {"s/a.yaml": "a: x\nb: {c: [1, true, null, ''], d_unencrypted: y}\n---\ne: z\n", "s/a.json": '{"a": "x", "b": {"c": [1, 2.5]}}',
             "s/a.env": "A=x\nB=y\n", "s/a.ini": "[one]\na = x\nb = y\n", "s/a.txt": "hello\n"}
    root = repo(tmp, {".sops.yaml": RULE % ALICE, **plain}, plain)
    assert codes(root) == set(), sp.check(root)
    for name in list(plain)[:4]:
        text = (root / name).read_text()
        broken, n = re.subn(r"ENC\[[^\]]*\]", "oops", text, count=1)
        assert n == 1
        (root / name).write_text(broken)
        assert sops(root, "decrypt", name).returncode != 0, name
        assert codes(root) == {("error", "plain-value", name)}, (name, sp.check(root))
        (root / name).write_text(text)


def test_selection(tmp):
    """Which values are encrypted, for random settings and documents, compared with what sops did."""
    rnd = random.Random(7)
    words = ["password", "data", "stringData", "user_unencrypted", "x", "db-pass", "Key", "token_enc", "unencrypted", "a.b"]
    settings = [{}, {"encrypted_regex": "^(data|stringData)$"}, {"encrypted_regex": "pass|[Kk]ey"}, {"unencrypted_regex": "^(x|data)$"}, {"encrypted_suffix": "_enc"},
                {"unencrypted_suffix": "ted"}, {"encrypted_regex": "(?i)KEY$"}, {"unencrypted_regex": "\\."}]

    def tree(depth):
        kind = rnd.random()
        if depth == 0 or kind < 0.3:
            return rnd.choice(["text", "", None, 5, True, 1.5])
        if kind < 0.45:
            return [tree(depth - 1) for _ in range(rnd.randint(1, 3))]
        return {k: tree(depth - 1) for k in rnd.sample(words, rnd.randint(1, 4))}

    compared = 0
    for i in range(40):
        s = settings[i % len(settings)]
        doc = {k: tree(3) for k in rnd.sample(words, 4)}
        root = repo(tmp, {".sops.yaml": yaml.safe_dump({"creation_rules": [{"age": ALICE, **s}]}), "f.yaml": yaml.safe_dump(doc)}, ["f.yaml"])
        got = sp.parse("f.yaml", (root / "f.yaml").read_text())
        for path, value, _, _ in got.leaves:
            if value:
                compared += 1
                assert sp.selected(path, got.metadata) == value.startswith("ENC["), (s, path)
        assert not {f for f in sp.check(root)[0] if f.level == "error"}
    assert compared > 200, compared


def test_keys(tmp):
    """old-keys is reported exactly when `sops updatekeys` would change the file."""
    rules = {"same": f"age: {ALICE}", "list": f"age: ['{ALICE}']", "added": f"age: '{ALICE},{BOB}'", "swapped": f"age: {BOB}", "groups": f"key_groups: [{{age: ['{ALICE}']}}]",
             "merge": f"key_groups: [{{merge: [{{age: ['{ALICE}']}}]}}]", "two groups": f"key_groups: [{{age: ['{ALICE}']}}, {{age: ['{BOB}']}}]"}
    for name, rule in rules.items():
        root = repo(tmp, {".sops.yaml": f"creation_rules: [{{age: {ALICE}}}]", "f.yaml": "a: x"}, ["f.yaml"])
        (root / ".sops.yaml").write_text(f"creation_rules: [{{{rule}}}]")
        found = ("error", "old-keys", "f.yaml") in codes(root)
        p = sops(root, "updatekeys", "-y", "f.yaml")
        assert p.returncode == 0, p.stderr
        assert found == ("already up to date" not in p.stderr), (name, p.stderr)
        assert ("error", "old-keys", "f.yaml") not in codes(root), name


def test_rules(tmp):
    """The first rule that matches, and patterns that sops refuses."""
    for pattern, ok in {r"\.yaml$": True, "*.yaml": False, "(?=s)": False, "s(?!x)": False, r"(s)\1": False, "[": False, "^s/": True, "(?i)^S/": True,
                        "s/**/a.yaml": False, r"^\Qs/\E": True, "[[:alpha:]]/": True, r"yaml\z": True, "nothing": None}.items():
        root = repo(tmp, {".sops.yaml": yaml.safe_dump({"creation_rules": [{"path_regex": pattern, "age": ALICE}]}), "s/a.yaml": "a: x"})
        p = sops(root, "encrypt", "-i", "s/a.yaml")
        assert (p.returncode == 0) == bool(ok), (pattern, p.stderr)
        got = codes(root)
        assert (("error", "config", ".sops.yaml") in got) == (ok is False), (pattern, got)
        assert (("info", "unused-rule", ".sops.yaml") in got) == (ok is None), (pattern, got)


CONFIGS = [  # (rules, part of the message, whether sops refuses it)
    ("creation_rules: [{path_regex: a, age: %A, encrypted_regexp: '^data$'}]", "sops ignores `encrypted_regexp`", False),
    ("creation_rule: [{age: %A}]", "Did you mean `creation_rules`", True),
    ("creation_rules: [{age: %A, encrypted_regex: a, unencrypted_suffix: b}]", "sops refuses", True),
    ("creation_rules: [{age: %Ax}]", "not a valid age recipient", True),
    ("creation_rules: [{path_regex: \"\\.yaml\", age: %A}]", "use single quotes", True),
    ("creation_rules: [{path_regex: '.yaml'}]", "it has no key", True),
    ("creation_rules: [{age: %A}, {path_regex: a, age: %A}]", "rule 2 is never used", False),
    ("creation_rules: [{age: %B, key_groups: [{age: ['%A']}]}]", "sops ignores `age`", False),
    ("creation_rules: [{key_groups: [{age: ['%A']}, {age: ['%B']}]}]", "a key from each", False),
    ("creation_rules: [{path_regex: 's/*.yaml', age: %A}, {age: %A}]", "To match s/a.yaml, write `s/[^/]*\\.yaml$`", False),
]


def test_config(tmp):
    for text, message, refused in CONFIGS:
        root = repo(tmp, {".sops.yaml": text.replace("%A", ALICE).replace("%B", BOB), "s/a.yaml": "a: x"})
        found = " ".join(f"{f.message} {f.fix}" for f in sp.check(root)[0])
        assert message in found, (text, found)
        assert (sops(root, "encrypt", "s/a.yaml").returncode != 0) == refused, text


def test_files(tmp):
    secret = "apiVersion: v1\nkind: Secret\nmetadata: {name: x}\nstringData: {password: hunter22}\n"
    base = {".sops.yaml": RULE % ALICE, "s/one.yaml": secret, "s/two.yaml": secret}
    root = repo(tmp, {**base, "s/three.yaml": secret, "other/x.yaml": secret, "s/values.example.yaml": secret}, ["s/one.yaml", "s/two.yaml"])
    assert codes(root) == {("error", "not-encrypted", "s/three.yaml")}
    assert [f.file for f in sp.check(root, ["s/three.yaml"])[0]] == ["s/three.yaml"] and sp.check(root, ["s/one.yaml"]) == ([], 1)
    (root / ".sops.yaml").write_text(RULE % ALICE + "# sopsproof: allow not-encrypted s/three.yaml\n")
    assert codes(root) == set()

    text = (root / "s/one.yaml").read_text()
    (root / "s/one.yaml").write_text(text[: text.index("sops:")])
    assert codes(root) == {("error", "metadata", "s/one.yaml")}
    (root / "s/one.yaml").write_text("<<<<<<< HEAD\n" + text + "=======\n>>>>>>> x\n")
    assert codes(root) == {("error", "conflict", "s/one.yaml")}
    (root / "s/one.yaml").write_text(text.replace("unencrypted_suffix: _unencrypted", "encrypted_regex: ^nothing$"))
    if "encrypted_regex" not in (root / "s/one.yaml").read_text():
        (root / "s/one.yaml").write_text(text.replace("    mac:", "    encrypted_regex: ^nothing$\n    mac:"))
    assert sops(root, "decrypt", "s/one.yaml").returncode != 0
    assert ("error", "stays-encrypted", "s/one.yaml") in codes(root)

    root = repo(tmp, {".sops.yaml": f"creation_rules: [{{age: {ALICE}, encrypted_regex: '^data$'}}]", "a.yaml": secret, "key.txt": KEYS.read_text()}, ["a.yaml"])
    assert codes(root) == {("warning", "clear-secret", "a.yaml"), ("error", "private-key", "key.txt")}
    out = sp.report(sp.check(root)[0], 1, "text") + sp.report(sp.check(root)[0], 1, "json") + sp.report(sp.check(root)[0], 1, "github")
    assert "hunter22" not in out and "AGE-SECRET" not in out


def test_who(tmp):
    config = f"keys:\n  - &alice {ALICE}\n  - &bob {BOB}\ncreation_rules:\n  - path_regex: ^a\n    key_groups: [{{age: [*alice, *bob]}}]\n  - key_groups: [{{age: [*alice]}}, {{age: [*bob]}}]\n"
    root = repo(tmp, {".sops.yaml": config, "a.yaml": "a: x", "b.yaml": "a: x"}, ["a.yaml", "b.yaml"])
    run = lambda *a: subprocess.run([sys.executable, sp.__file__, "who", "-C", str(root), *a], capture_output=True, text=True)
    assert "alice (age1" in run().stdout and "2 of 2 files, 1 of them only together" in run().stdout
    assert run("alice", "a.yaml").returncode == 0 and run(BOB, "b.yaml").returncode == 1
    # A pair made with ssh-to-age 1.3.0.
    assert sp.ssh_to_age("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBI1+Q+ntzANebtnicCiAY29uqLGWOaOGLEa8bUqOVmS x") == "age1a8pk4akrdamj7nvqy3zywgtny8dxz7t5xzu7u8v9mhrayp9freqsqatyrs"
    assert sp.ssh_to_age("ssh-ed25519 AAAA") is None


if __name__ == "__main__":
    for name, test in list(globals().items()):
        if name.startswith("test_"):
            with tempfile.TemporaryDirectory() as t:
                test(t)
            print("ok  ", name)
    print("all tests passed")
