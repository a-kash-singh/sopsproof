"""Runs the examples of the demo page for real and writes results.js. Needs `sops` and `age-keygen` on the PATH.
Run: python docs/build_demo.py"""
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import sopsproof as sp


def key():
    return re.search(r"age1\w+", subprocess.run(["age-keygen"], capture_output=True, text=True, check=True).stdout)[0]


ALICE, BOB, WEB = key(), key(), key()
BOTH = f"keys:\n  - &alice {ALICE}\n  - &bob {BOB}\ncreation_rules:\n  - path_regex: ^secrets/\n    age:\n      - *alice\n      - *bob\n"
NOW = BOTH.replace("&bob " + BOB, "&web1 " + WEB).replace("*bob", "*web1")
SECRET = "apiVersion: v1\nkind: Secret\nmetadata:\n  name: api\nstringData:\n  password: hunter2\n"
DB, MAIL = "user: shop\npassword: hunter2\n", "user: post\npassword: swordfish\n"
SOME = "creation_rules:\n  - path_regex: ^secrets/\n    encrypted_regex: %s\n    age: " + ALICE + "\n"
GLOB = "creation_rules:\n  - path_regex: %s\n    age: " + ALICE + "\n"


def repo(config, encrypted=None, plain=None, later=None, edit=None):
    """A repository with files encrypted under config. Then .sops.yaml is replaced with later, and edit changes a file by hand."""
    root = Path(tempfile.mkdtemp())
    for name, text in {".sops.yaml": config, **(encrypted or {}), **(plain or {})}.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text)
    for name in encrypted or {}:
        subprocess.run(["sops", "encrypt", "-i", name], cwd=root, check=True, capture_output=True)
    if later:
        (root / ".sops.yaml").write_text(later)
    if edit:
        name, pattern, new = edit
        text, n = re.subn(pattern, new, (root / name).read_text(), count=1, flags=re.M)
        assert n == 1
        (root / name).write_text(text)
    return root


def run(root, shown):
    """What the page shows of a file: without the sops block, and with long values cut."""
    text = (root / shown).read_text()
    if shown != ".sops.yaml":
        keys = [n for n, k in (("alice", ALICE), ("bob", BOB), ("web1", WEB)) if k in text]
        text = re.sub(r"^sops:\n(?:[ ].*\n?)*", "", text, flags=re.M) + ("sops:\n  # can be read by " + " and ".join(keys) + "\n" if keys else "")
    text = re.sub(r"(ENC\[AES256_GCM,data:[^,]{0,8})[^\]]*\]", r"\1...]", re.sub(r"(age1\w{6})\w{40,}", r"\1...", text))
    findings = [f._asdict() for f in sp.check(root)[0]]
    return {"file": shown, "text": text.rstrip("\n"), "findings": findings}


# title, why, (repository, file to show), how, (repository, file to show)
EXAMPLES = [
    ("Remove a person", "Bob left and was taken out of .sops.yaml. Their key can still open the file.",
     (repo(BOTH, {"secrets/db.yaml": DB}, later=NOW), "secrets/db.yaml"),
     "Run sops updatekeys, then change the secrets, because Bob may have kept a copy.", (repo(NOW, {"secrets/db.yaml": DB}), "secrets/db.yaml")),
    ("Forget to encrypt", "A new file next to encrypted ones, committed as it is.",
     (repo(NOW, {"secrets/db.yaml": DB, "secrets/mail.yaml": MAIL}, {"secrets/api.yaml": "token: not-a-real-token\n"}), "secrets/api.yaml"),
     "Encrypt it, and change the secret if it was pushed.",
     (repo(NOW, {"secrets/db.yaml": DB, "secrets/mail.yaml": MAIL, "secrets/api.yaml": "token: not-a-real-token\n"}), "secrets/api.yaml")),
    ("Edit without sops", "Someone changed one value in a text editor. Now sops can not decrypt the file.",
     (repo(NOW, {"secrets/mail.yaml": MAIL}, edit=("secrets/mail.yaml", r"^user: .*$", "user: newsletter")), "secrets/mail.yaml"),
     "Make the change with sops edit.", (repo(NOW, {"secrets/mail.yaml": MAIL}), "secrets/mail.yaml")),
    ("Miss a field", "The rule encrypts data, but this Secret uses stringData.",
     (repo(SOME % "^data$", {"secrets/api.yaml": SECRET}), "secrets/api.yaml"),
     "Name both fields in the rule.", (repo(SOME % "^(data|stringData)$", {"secrets/api.yaml": SECRET}), "secrets/api.yaml")),
    ("Write a glob", "path_regex is a regular expression. This one looks like a file pattern and matches nothing.",
     (repo(GLOB % "prod/*.yaml", plain={"prod/web.yaml": "replicas: 2\n"}), ".sops.yaml"),
     "Write it as a regular expression.", (repo(GLOB % r"prod/[^/]*\.yaml$", {"prod/web.yaml": "replicas: 2\n"}), ".sops.yaml")),
]

if __name__ == "__main__":
    out = [{"title": t, "why": why, "before": run(*a), "how": how, "after": run(*b)} for t, why, a, how, b in EXAMPLES]
    (HERE / "results.js").write_text("// Written by build_demo.py\nconst DEMO = " + json.dumps(out, indent=1) + ";\n")
    for e in out:
        print(e["title"], *[(m, e[m]["text"], [(f["level"], f["code"], f["message"]) for f in e[m]["findings"]]) for m in ("before", "after")], sep="\n   ")
