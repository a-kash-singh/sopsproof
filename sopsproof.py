"""Checks a repository that uses SOPS, without any key: what is not encrypted, who can read it, and what .sops.yaml gets wrong.

Nothing is decrypted, and no value is ever printed."""
import argparse
import base64
import difflib
import fnmatch
import json
import os
import re
import subprocess
import sys
from collections import namedtuple
from pathlib import Path

import yaml

Finding = namedtuple("Finding", "level code file line message fix")
# metadata: the sops block as plain data. leaves: [(path, value or None, line, document)]. A value is a str, or None for null.
Doc = namedtuple("Doc", "metadata leaves kinds")
Rule = namedtuple("Rule", "index line regex pattern groups data")

Loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
ENC = re.compile(r"ENC\[AES256_GCM,data:(.+),iv:(.+),tag:(.+),type:(.+)\]")
SELECTORS = ("unencrypted_suffix", "encrypted_suffix", "unencrypted_regex", "encrypted_regex", "unencrypted_comment_regex", "encrypted_comment_regex")
RULE_KEYS = {"path_regex", "kms", "aws_profile", "age", "pgp", "gcp_kms", "hckms", "azure_keyvault", "hc_vault_transit_uri", "key_groups",
             "shamir_threshold", "mac_only_encrypted", *SELECTORS}
GROUP_KEYS = {"merge", "kms", "gcp_kms", "hckms", "azure_keyvault", "hc_vault", "age", "pgp"}
KEY_FIELDS = ("age", "pgp", "kms", "gcp_kms", "hckms", "azure_keyvault", "hc_vault_transit_uri")
MAX_SIZE = 5_000_000


class Bad(Exception):
    pass


# ------------------------------------------------------------------ reading


def git(root, *args):
    p = subprocess.run(["git", "-C", str(root), *args], capture_output=True)
    return p.stdout.decode(errors="surrogateescape") if p.returncode == 0 else None


def list_files(root):
    """Every file that is committed, staged or would be added by git add, or every file when this is no repository."""
    out = git(root, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
    if out is None:
        return sorted(p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file())
    return sorted({f for f in out.split("\0") if f and (root / f).is_file() and not (root / f).is_symlink()})


def read(path):
    try:
        if path.stat().st_size > MAX_SIZE:
            return None
        text = path.read_bytes()
    except OSError:
        return None
    if b"\0" in text[:8000]:
        return None
    return text.decode("utf-8", errors="replace").removeprefix("\ufeff")


def to_data(node, seen=()):
    """A YAML node as plain data where every scalar is a str, or None for null."""
    if id(node) in seen:
        raise Bad("an alias contains itself")
    if isinstance(node, yaml.ScalarNode):
        return None if node.tag == "tag:yaml.org,2002:null" else node.value
    seen = (*seen, id(node))
    if isinstance(node, yaml.SequenceNode):
        return [to_data(n, seen) for n in node.value]
    out = {}
    for k, v in node.value:
        if k.tag == "tag:yaml.org,2002:merge":
            for m in v.value if isinstance(v, yaml.SequenceNode) else [v]:
                merged = to_data(m, seen)
                out = {**merged, **out} if isinstance(merged, dict) else out
        elif isinstance(k, yaml.ScalarNode):
            out[k.value] = to_data(v, seen)
    return out


def walk(node, path, doc, out, seen=()):
    if id(node) in seen or len(out) > 200_000:
        raise Bad("the aliases in it expand too far")
    if isinstance(node, yaml.ScalarNode):
        out.append((path, None if node.tag == "tag:yaml.org,2002:null" else node.value, node.start_mark.line + 1, doc))
        return
    seen = (*seen, id(node))
    for item in node.value:
        if isinstance(node, yaml.SequenceNode):
            walk(item, path, doc, out, seen)
        else:
            key = item[0].value if isinstance(item[0], yaml.ScalarNode) else "?"
            if path or key != "sops":
                walk(item[1], (*path, key), doc, out, seen)


def parse_yaml(text):
    try:
        nodes = [n for n in yaml.compose_all(text, Loader=Loader) if n is not None]
    except (yaml.YAMLError, RecursionError, ValueError) as e:
        mark = getattr(e, "problem_mark", None)
        raise Bad(f"it is not valid YAML: {getattr(e, 'problem', None) or 'it can not be read'}" + (f" (line {mark.line + 1})" if mark else ""))
    metadata, leaves, kinds = None, [], []
    for i, node in enumerate(nodes):
        kinds.append(None)
        if isinstance(node, yaml.MappingNode):
            for k, v in node.value:
                if isinstance(k, yaml.ScalarNode) and k.value == "sops" and isinstance(v, yaml.MappingNode) and metadata is None:
                    metadata = to_data(v)
                if isinstance(k, yaml.ScalarNode) and k.value == "kind" and isinstance(v, yaml.ScalarNode):
                    kinds[i] = v.value
        walk(node, (), i, leaves)
    return Doc(metadata, leaves, kinds)


def unflatten(pairs):
    """{"age__list_0__map_enc": x} as sops writes it to .env and .ini files, back to nested data."""
    root = {}
    for name, value in pairs:
        parts = re.split(r"__(?=map_|list_\d)", name)
        keys = [parts[0]] + [int(p[5:]) if p.startswith("list_") else p[4:] for p in parts[1:]]
        at = root
        for k in keys[:-1]:
            at = at.setdefault(k, {}) if isinstance(at, dict) else {}
        if isinstance(at, dict):
            at[keys[-1]] = value.replace("\\n", "\n")
    fold = lambda v: [fold(v[k]) for k in sorted(v)] if v and all(isinstance(k, int) for k in v) else {k: fold(x) if isinstance(x, dict) else x for k, x in v.items()}
    return {k: fold(v) if isinstance(v, dict) else v for k, v in root.items()}


def parse_lines(text, ini):
    metadata, leaves, section = [], [], "DEFAULT"
    for n, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if not s or s[0] in "#;":
            continue
        if ini and s[0] == "[" and s[-1] == "]":
            section = s[1:-1]
            continue
        if "=" not in line:
            continue
        key, value = (x.strip() for x in line.split("=", 1)) if ini else line.split("=", 1)
        if ini and section == "sops":
            metadata.append((key, value.strip('`"')))
        elif not ini and key.startswith("sops_"):
            metadata.append((key[5:], value))
        else:
            leaves.append(((section, key) if ini else (key,), value, n, 0))
    return Doc(unflatten(metadata) or None, leaves, [None])


def kind_of(path):
    suffix = Path(path).suffix.lower()
    return {".yaml": "yaml", ".yml": "yaml", ".json": "json", ".env": "env", ".ini": "ini"}.get(suffix, "binary")


def parse(path, text):
    """The content as sops would load it. Raises Bad."""
    kind = kind_of(path)
    if kind in ("env", "ini"):
        return parse_lines(text, kind == "ini")
    if kind == "binary":  # sops writes JSON, unless it was told another type
        if not re.search(r"^\s*\"?sops(\"?:|_mac=)|^\[sops\]", text, re.M):
            return Doc(None, [], [])
        if re.search(r"^sops_mac=", text, re.M) or "\n[sops]" in text:
            return parse_lines(text, "\n[sops]" in text)
    # Tabs are only allowed between tokens in JSON, and the YAML parser gives line numbers.
    return parse_yaml(text.replace("\t", " ") if kind != "yaml" and text.lstrip()[:1] in "{[" else text)


def is_encrypted(doc):
    return bool(doc.metadata) and bool({"mac", "lastmodified"} & doc.metadata.keys())


# ------------------------------------------------------- what sops would do


def go_regex(pattern):
    """The compiled pattern, or None when it is valid for Go but can not be checked here. Raises Bad when sops refuses it."""
    if re.search(r"(?<!\\)(?:\\\\)*\(\?(?:=|!|<=|<!|>|#|\()", pattern):
        raise Bad("it uses a lookahead or lookbehind, which Go regular expressions do not have")
    if re.search(r"(?<!\\)(?:\\\\)*\\[1-9]", pattern):
        raise Bad("it uses a backreference, which Go regular expressions do not have")
    if re.search(r"\\[pPQEC]|\[\[:|\(\?[a-zA-Z-]*U", pattern):
        return None
    try:
        return re.compile(pattern.replace(r"\z", r"\Z") if r"\\z" not in pattern else pattern)
    except re.error as e:
        if "global flags" in str(e) or "(?<" in pattern:
            return None
        raise Bad(f"it is not a valid regular expression: {e}")


def selected(path, metadata):
    """Whether sops encrypts the value at this path, or None when that depends on comments."""
    if metadata.get("encrypted_comment_regex") or metadata.get("unencrypted_comment_regex"):
        return None
    if s := metadata.get("encrypted_suffix"):
        return any(p.endswith(s) for p in path)
    for name, hit in (("encrypted_regex", True), ("unencrypted_regex", False)):
        if metadata.get(name):
            try:
                r = go_regex(metadata[name])
            except Bad:
                return None
            return r and any(r.search(p) for p in path) == hit
    s = metadata.get("unencrypted_suffix") or "_unencrypted"
    return not any(p.endswith(s) for p in path)


CHARS = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def polymod(values):
    c = 1
    for v in values:
        top, c = c >> 25, (c & 0x1FFFFFF) << 5 ^ v
        for i, g in enumerate((0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)):
            c ^= g if top >> i & 1 else 0
    return c


def bech32_ok(text):
    prefix, _, data = text.rpartition("1")
    if not prefix or text != text.lower() or len(data) < 7 or any(c not in CHARS for c in data):
        return False
    return polymod([*(ord(c) >> 5 for c in prefix), 0, *(ord(c) & 31 for c in prefix), *(CHARS.index(c) for c in data)]) == 1


def ssh_to_age(key):
    """The age recipient that ssh-to-age makes from an ssh-ed25519 public key, or None."""
    try:
        raw = base64.b64decode(key.split()[1])
    except (IndexError, ValueError):
        return None
    if not key.startswith("ssh-ed25519 ") or len(raw) != 51:
        return None
    p = 2**255 - 19
    y = int.from_bytes(raw[-32:], "little") & (2**255 - 1)
    u = (1 + y) * pow(1 - y, -1, p) % p  # from the Edwards to the Montgomery form of the curve
    bits = "".join(f"{b:08b}" for b in u.to_bytes(32, "little")) + "0000"
    data = [int(bits[i: i + 5], 2) for i in range(0, 260, 5)]
    prefix = [ord(c) >> 5 for c in "age"] + [0] + [ord(c) & 31 for c in "age"]
    check = polymod([*prefix, *data, *[0] * 6]) ^ 1
    return "age1" + "".join(CHARS[d] for d in [*data, *(check >> 5 * (5 - i) & 31 for i in range(6))])


def check_recipient(r):
    if re.match(r"AGE-(SECRET-KEY|PLUGIN)-", r, re.I):
        raise Bad("this is a private key. Take it out of the file, make a new key and encrypt every file again")
    if r.startswith("age1"):
        if not bech32_ok(r) or r.count("1") == 1 and len(r) != 62:
            raise Bad(f"{r} is not a valid age recipient: a character is wrong or missing")
    elif not re.match(r"ssh-(rsa|ed25519) \S+", r):
        raise Bad(f"{short(r)} is not an age recipient")


def as_list(value):
    if value is None or value == "":
        return []
    if isinstance(value, str):
        return [x.strip() for x in value.split(",") if x.strip()]
    if isinstance(value, list) and all(isinstance(x, str) for x in value):
        return value
    raise Bad("the keys must be a string or a list of strings")


def kms_name(arn, role=None, context=None, profile=None):
    arn = arn.replace(" ", "")
    if (i := arn.find("+arn:")) > 0:
        arn, role = arn[:i], arn[i + 1:]
    name = arn + (f"+{role}" if role else "")
    ctx = ",".join(f"{k}:{v}" for k, v in sorted((context or {}).items()))
    return f"{name}|{ctx}|{profile}" if profile else f"{name}|{ctx}" if ctx else name


def recipients(group, config):
    """The keys of a group as the set of names that sops compares. The field names differ between .sops.yaml and a file."""
    get = lambda k: group.get(k) or []
    if config:
        out = set()
        for g in get("merge"):
            out |= recipients(g, True)
        for a in as_list(group.get("age")):
            for r in as_list(a):
                check_recipient(r)
                out.add(r)
        for r in as_list(group.get("pgp")):
            r = r.replace(" ", "")
            if not re.fullmatch(r"(0x)?[0-9A-Fa-f]{16,64}", r):
                raise Bad(f"{short(r)} is not a PGP fingerprint")
            out.add(r)
        for k in get("kms") if isinstance(group.get("kms"), list) else as_list(group.get("kms")):
            out.add(kms_name(k.get("arn") or "", k.get("role"), k.get("context"), k.get("aws_profile")) if isinstance(k, dict)
                    else kms_name(k, profile=group.get("aws_profile")))
        out |= {k["resource_id"] if isinstance(k, dict) else k for k in (get("gcp_kms") if isinstance(group.get("gcp_kms"), list) else as_list(group.get("gcp_kms")))}
        out |= {k["key_id"] if isinstance(k, dict) else k for k in get("hckms")}
        for k in get("azure_keyvault") if isinstance(group.get("azure_keyvault"), list) else as_list(group.get("azure_keyvault")):
            if isinstance(k, dict):
                k = f"{k.get('vaultUrl')}/keys/{k.get('key')}/{k.get('version') or ''}"
            out.add(k if k.count("/") > 4 else k + "/")
        out |= {re.sub(r"(?<!:)/+", "/", k).rstrip("/") for k in as_list(group.get("hc_vault")) + as_list(group.get("hc_vault_transit_uri"))}
        return out
    return ({k.get("recipient") for k in get("age")} | {k.get("fp") for k in get("pgp")}
            | {kms_name(k.get("arn") or "", k.get("role"), k.get("context"), k.get("aws_profile")) for k in get("kms")}
            | {k.get("resource_id") for k in get("gcp_kms")} | {k.get("key_id") for k in get("hckms")}
            | {f"{k.get('vault_url')}/keys/{k.get('name')}/{k.get('version') or ''}" for k in get("azure_kv")}
            | {f"{k.get('vault_address')}/v1/{k.get('engine_path')}/keys/{k.get('key_name')}" for k in get("hc_vault")}) - {None}


def file_groups(metadata):
    single = recipients(metadata, False)
    return [single] if single else [recipients(g, False) for g in metadata.get("key_groups") or []]


def key_changes(have, want):
    """(added, removed) as sops updatekeys sees it: group by group."""
    added, removed = [], []
    for i in range(max(len(have), len(want))):
        a, b = have[i] if i < len(have) else set(), want[i] if i < len(want) else set()
        # Without a version in .sops.yaml, sops asks Azure for the latest one. That is unknown here.
        anyversion = {x for x in b if "/keys/" in x and x.endswith("/") and any(y.startswith(x) for y in a)}
        # The same PGP key, once as a long fingerprint and once as a short ID.
        same = {x for x in a ^ b for y in a ^ b if x != y and re.fullmatch(r"(0x)?[0-9A-Fa-f]{16,}", x) and (y.endswith(x[-16:]) and min(len(x), len(y)) <= 18)}
        added += sorted(b - a - anyversion - same)
        removed += sorted(x for x in a - b - same if not any(x.startswith(v) for v in anyversion))
    return added, removed


def short(text):
    text = str(text)
    return text if len(text) <= 60 else text[:28] + "..." + text[-12:]


# ------------------------------------------------------------------ .sops.yaml


class Config:
    def __init__(self, root, file):
        self.file, self.findings, self.rules, self.names, self.allowed, self.broken = file, [], [], {}, [], False
        text = read(root / file) or ""
        self.dir = Path(file).parent.as_posix().removeprefix(".")
        for m in re.finditer(r"#\s*sopsproof:\s*allow\s+([\w-]+)(?:[ \t]+(\S+))?", text):
            self.allowed.append((m[1], m[2] or "*"))
        if re.search(r"^\s*(-|[\w-]+:).*(\$\{|\{\{|[#%]\{)", text, re.M):  # a template of a config
            self.broken = True
            return
        try:
            node = yaml.compose(text, Loader=Loader)
            data = to_data(node) if node else {}
            anchor = None
            for token in yaml.scan(text, Loader=Loader):  # the names people give to keys: - &alice age1...
                if isinstance(token, yaml.AnchorToken):
                    anchor = token.value
                elif isinstance(token, yaml.ScalarToken) and anchor:
                    self.names[token.value.strip()], anchor = anchor, None
                elif not isinstance(token, yaml.TagToken):
                    anchor = None
        except (yaml.YAMLError, Bad) as e:
            mark = getattr(e, "problem_mark", None)
            hint = ' In double quotes a backslash must be written twice: use single quotes.' if "escape character" in str(e) else ""
            self.add("error", "config", mark.line + 1 if mark else None, f"sops can not read this file: {getattr(e, 'problem', None) or e}.{hint}")
            self.broken = True
            return
        if not isinstance(data, dict):
            self.add("error", "config", 1, "sops can not read this file: it must be a mapping with creation_rules")
            self.broken = True
            return
        top = {k.value: (k, v) for k, v in node.value if isinstance(k, yaml.ScalarNode)} if node else {}
        for name, (k, _) in top.items():
            if name not in ("creation_rules", "destination_rules", "stores") and (near := difflib.get_close_matches(name, ["creation_rules", "destination_rules"], 1, 0.8)):
                self.add("error", "config", k.start_mark.line + 1, f"sops ignores `{name}`", f"Did you mean `{near[0]}`?")
        rules = data.get("creation_rules")
        if rules is not None and not (isinstance(rules, list) and all(isinstance(r, dict) for r in rules)):
            self.add("error", "config", top["creation_rules"][0].start_mark.line + 1, "creation_rules must be a list")
            self.broken = True
            return
        for i, rule in enumerate(rules or []):
            self.rule(i, rule, top["creation_rules"][1].value[i])

    def add(self, level, code, line, message, fix=""):
        self.findings.append(Finding(level, code, self.file, line, message, fix))

    def rule(self, i, rule, node):
        line = node.start_mark.line + 1
        lines = {k.value: k.start_mark.line + 1 for k, _ in node.value if isinstance(k, yaml.ScalarNode)}
        what = f"rule {i + 1}"
        for key in rule.keys() - RULE_KEYS:
            near = difflib.get_close_matches(key, sorted(RULE_KEYS), 1, 0.75)
            self.add("error" if near else "warning", "config", lines.get(key), f"{what}: sops ignores `{key}`, it is not a setting", f"Did you mean `{near[0]}`?" if near else "")
        used = [s for s in SELECTORS if rule.get(s)]
        if len(used) > 1:
            self.add("error", "config", lines[used[1]], f"{what}: sops refuses {' together with '.join(used)}", "Keep one of them.")
        pattern, regex = rule.get("path_regex") or "", None
        for name in ("path_regex", *(s for s in used if s.endswith("regex"))):
            if rule.get(name):
                try:
                    compiled = go_regex(rule[name])
                    regex = compiled if name == "path_regex" else regex
                except Bad as e:
                    hint = "This looks like a file pattern. As a regular expression it is " + repr(glob_regex(rule[name])) if name == "path_regex" and "*" in rule[name] else ""
                    self.add("error", "config", lines[name], f"{what}: sops refuses {name} `{rule[name]}`: {e}", hint)
        groups = None
        try:
            if rule.get("key_groups"):
                groups = [recipients(g, True) for g in rule["key_groups"]]
                for g, n in zip(rule["key_groups"], next(v for k, v in node.value if k.value == "key_groups").value):
                    for key in g.keys() - GROUP_KEYS:
                        near = difflib.get_close_matches(key, sorted(GROUP_KEYS), 1, 0.7)
                        self.add("error", "config", n.start_mark.line + 1, f"{what}: sops ignores `{key}` in a key group", f"Did you mean `{near[0]}`?" if near else "")
                if extra := [k for k in KEY_FIELDS if rule.get(k)]:
                    self.add("error", "config", lines[extra[0]], f"{what}: sops ignores `{extra[0]}`, because the rule has key_groups", "Move these keys into a key group.")
                if len(groups) > 1 and (empty := [n for n, g in enumerate(groups, 1) if not g]):
                    self.add("error", "config", lines["key_groups"], f"{what}: key group {empty[0]} has no key")
                elif len(groups) > 1 and not int(rule.get("shamir_threshold") or 0) and all(groups):
                    self.add("info", "config", lines["key_groups"], f"{what}: a reader needs a key from each of the {len(groups)} groups, not from one of them",
                             "If one key should be enough, put all keys into one group.")
                if int(rule.get("shamir_threshold") or 0) > len(groups):
                    self.add("error", "config", lines["shamir_threshold"], f"{what}: shamir_threshold is higher than the number of key groups")
            else:
                groups = [recipients(rule, True)]
            if not any(groups):
                self.add("error", "config", line, f"{what}: it has no key, so nothing can be encrypted with it")
        except (Bad, AttributeError, KeyError, TypeError, ValueError) as e:
            groups = None
            self.add("error", "config", line, f"{what}: {e if isinstance(e, Bad) else 'its keys can not be read'}")
        if self.rules and (first := next((r for r in self.rules if not r.pattern or r.pattern == pattern), None)):
            self.add("error", "config", line, f"{what} is never used: rule {first.index + 1} above it matches the same files", "sops takes the first rule that matches. Move the general rule to the end.")
        self.rules.append(Rule(i, line, regex, pattern, groups, rule))

    def inside(self, file):
        return file.startswith(self.dir + "/") if self.dir else True

    def match(self, file):
        """(rule or None, whether that is certain)."""
        name = file[len(self.dir) + 1:] if self.dir else file
        for r in self.rules:
            if not r.pattern:
                return r, True
            if not r.regex:
                return None, False
            if r.regex.search(name):
                return r, True
        return None, True

    def label(self, key):
        return f"{self.names[key]} ({short(key)})" if key in self.names else short(key)


def glob_regex(pattern):
    out = re.sub(r"(?<!\.)\*+/?", lambda m: ".*" if "**" in m[0] else "[^/]*" + ("/" if m[0].endswith("/") else ""), re.sub(r"(?<!\\)\.(?!\*)", r"\\.", pattern))
    return out + ("" if out.endswith("$") else "$")


# ------------------------------------------------------------------ checks

NAMED_SECRET = re.compile(r"(?:^|[/._-])(?:enc|encrypted|sops)\.(?:ya?ml|json|env|ini|txt)$", re.I)
NOT_A_SECRET = re.compile(r"(?:^|[/._-])(?:example|sample|template|tmpl|tpl|dist|schema|test|tests|testdata|fixtures?)(?:$|[/._-])|\.(?:md|nix|pub|py|go|sh|tf|j2|lock|toml|rs|ts|js)$"
                          r"|(?:^|/)(?:\.sops\.ya?ml|\.git\w+|kustomization\.ya?ml|README\w*|LICENSE)$|^\.github/", re.I)
SECRET_KEY = re.compile(r"(?:^|[_.-])(?:password|passwd|passphrase|secret_?key|private_?key|api_?key|access_?token|auth_?token|client_?secret|bot_?token)$", re.I)
PRIVATE_KEY = re.compile(r"AGE-SECRET-KEY-(?:PQ-)?1[0-9A-Z]{50,}|-----BEGIN PGP PRIVATE KEY BLOCK-----(?=\s|\\[nr])")
APPLIED = "kubectl.kubernetes.io/last-applied-configuration"


def snake(key):
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", key)


def dotted(path):
    return ".".join(path)


def secret_leaves(doc):
    """Values of a Kubernetes Secret: (path, line)."""
    return [(p, line) for p, v, line, d in doc.leaves if v and doc.kinds[d] == "Secret" and p[0] in ("data", "stringData") and not ENC.match(v)
            and "{{" not in v and "${" not in v and not re.fullmatch(r"\$\w+|<.*>", v)]


def check_encrypted(file, doc, configs, out):
    add = lambda level, code, line, message, fix="": out.append(Finding(level, code, file, line, message, fix))
    m = doc.metadata
    plain, wrong, clear = [], [], []
    k8s = {p for p, _ in secret_leaves(doc)}
    for path, value, line, d in doc.leaves:
        if not value:
            continue  # sops leaves null and empty strings alone
        pick, enc = selected(path, m), bool(ENC.match(value))
        if pick and not enc:
            plain.append((path, line))
        elif pick is False and enc:
            wrong.append((path, line))
        elif pick is False and not enc and "{{" not in value:
            if path[-1] == APPLIED and doc.kinds[d] == "Secret":
                clear.insert(0, (path, line))
            elif path in k8s or SECRET_KEY.search(snake(path[-1])) and len(value) >= 6 and not re.fullmatch(r"(?i)true|false|\d+|\$\{?\w+\}?|/.*|<.*>", value):
                clear.append((path, line))
    names = lambda found: ", ".join(f"`{dotted(p)}`" for p, _ in found[:3]) + (f" and {len(found) - 3} more" if len(found) > 3 else "")
    if plain:
        add("error", "plain-value", plain[0][1], f"{names(plain)} {'is' if len(plain) == 1 else 'are'} not encrypted, but the file says {'it is' if len(plain) == 1 else 'they are'}. sops can not decrypt this file",
            "Someone edited it without sops. Take the value out, add it again with `sops edit`, and change the secret if this was pushed.")
    if wrong:
        add("error", "stays-encrypted", wrong[0][1], f"{names(wrong)} {'is' if len(wrong) == 1 else 'are'} encrypted, but the settings in the file say not to decrypt {'it' if len(wrong) == 1 else 'them'}. sops can not decrypt this file",
            f"Someone changed the sops block by hand or moved a key. Restore {next((s for s in SELECTORS if m.get(s)), 'the key name')}.")
    if clear:
        add("warning", "clear-secret", clear[0][1], f"{names(clear)} {'looks' if len(clear) == 1 else 'look'} like a secret and {'is' if len(clear) == 1 else 'are'} readable in the file",
            f"{next((s + ' is `' + m[s] + '`' for s in SELECTORS if m.get(s)), 'The name ends in _unencrypted')}. Change it so that it covers this.")
    if not m.get("mac"):
        add("error", "metadata", None, "the sops block has no mac, so sops refuses the file", "Restore the sops block from git.")
    have = file_groups(m)
    if not any(have):
        add("error", "metadata", None, "the sops block has no key, so nobody can decrypt the file", "Restore the sops block from git.")
        return
    configs = [c for c in configs if c.inside(file)]
    if not configs or any(c.broken for c in configs):
        return
    # sops uses the .sops.yaml nearest to the directory it runs in, so any of them can be the right one.
    answers = []
    for c in configs:
        rule, sure = c.match(file)
        if not sure or rule and rule.groups is None:
            return
        if rule:
            added, removed = key_changes(have, rule.groups)
            if not added and not removed:
                compare_settings(m, rule, c, add)
                return
            answers.append((c, rule, added, removed))
    if not answers:
        if any(c.rules for c in configs):
            add("warning", "no-rule", None, f"no rule in {configs[0].file} matches this file, so `sops updatekeys` can not change who reads it", "Add a rule, or fix the path_regex.")
        return
    c, rule, added, removed = answers[0]
    parts = []
    if removed:
        parts.append(f"{', '.join(map(c.label, removed[:4]))}{f' and {len(removed) - 4} more' if len(removed) > 4 else ''} can still read it")
    if added:
        parts.append(f"{', '.join(map(c.label, added[:4]))}{f' and {len(added) - 4} more' if len(added) > 4 else ''} can not read it yet")
    fix = f"Run `sops updatekeys {file}`."
    if removed:
        fix += f" Then run `sops rotate -i {file}` and change the secrets: old versions stay readable for a removed key."
    add("error", "old-keys", None, f"its keys differ from rule {rule.index + 1} in {c.file}: {' and '.join(parts)}", fix)


def compare_settings(m, rule, c, add):
    ours = {s: m.get(s) for s in SELECTORS if m.get(s) and (s, m[s]) != ("unencrypted_suffix", "_unencrypted")}
    theirs = {s: rule.data[s] for s in SELECTORS if rule.data.get(s) and (s, rule.data[s]) != ("unencrypted_suffix", "_unencrypted")}
    if ours != theirs:
        show = lambda d: ", ".join(f"{k} `{v}`" for k, v in d.items()) or "everything"
        add("warning", "old-settings", None, f"it encrypts {show(ours)}, but rule {rule.index + 1} in {c.file} says {show(theirs)}. `sops updatekeys` does not change this",
            "Decrypt the file and encrypt it again.")


def check(root, only=None):
    """Returns ([finding], number of encrypted files)."""
    files = list_files(root)
    configs = [Config(root, f) for f in files if Path(f).name == ".sops.yaml"]
    configs.sort(key=lambda c: -len(c.dir))
    out, encrypted, plain = [], set(), {}
    for f in files:
        if Path(f).name == ".sops.yml":
            if not any(Path(c.file).parent == Path(f).parent for c in configs):
                out.append(Finding("error", "config", f, None, "sops ignores this file", "Rename it to .sops.yaml."))
            continue
        text = read(root / f)
        if text is None:
            continue
        if m := PRIVATE_KEY.search(text):
            out.append(Finding("info" if NOT_A_SECRET.search(f) or f.startswith("docs/") else "error", "private-key", f, text[: m.start()].count("\n") + 1, "this is a private key", "Take it out, make a new key, and change every secret it could read."))
        if Path(f).name == ".sops.yaml":
            continue
        marked = "ENC[AES256_GCM" in text and ("sops" in text)
        if marked and re.search(r"^(<{7} |={7}$|>{7} )", text, re.M):
            out.append(Finding("error", "conflict", f, text[: re.search(r"^<{7} |^={7}$|^>{7} ", text, re.M).start()].count("\n") + 1, "it has git conflict markers",
                               "Take one side, then make the other change again with `sops edit`. A merge by hand breaks the mac."))
            encrypted.add(f)
            continue
        try:
            doc = parse(f, text)
        except Bad as e:
            if marked and kind_of(f) != "binary":
                out.append(Finding("error", "metadata", f, None, f"sops can not read this file: {e}"))
            continue
        if is_encrypted(doc):
            encrypted.add(f)
            check_encrypted(f, doc, configs, out)
        elif doc.leaves or kind_of(f) == "binary" and text.strip():
            plain[f] = doc
    check_plain(plain, encrypted, configs, files, out)
    check_rules(configs, files, encrypted, out)
    for c in configs:
        out += c.findings
    if only:  # the others are still read, because they show which files a rule is meant for
        out, encrypted = [x for x in out if x.file in only], encrypted & set(only)
    allowed = lambda x: any(x.code == code and fnmatch.fnmatch(x.file, (c.dir + "/" if c.dir else "") + pattern) or x.code == code and x.file == c.file and pattern == "*"
                            for c in configs for code, pattern in c.allowed)
    order = {"error": 0, "warning": 1, "info": 2}
    return sorted((x for x in out if not allowed(x)), key=lambda x: (order[x.level], x.file, x.line or 0)), len(encrypted)


def check_plain(plain, encrypted, configs, files, out):
    """Files that should be encrypted. A rule alone does not prove that: many rules match every YAML file."""
    matched = {}
    for f in [*(f for f in plain if not NOT_A_SECRET.search(f)), *encrypted]:
        for c in configs:
            if c.inside(f) and (rule := c.match(f)[0]):
                matched.setdefault((c.file, rule.index), (c, rule, []))[2].append(f)
                break
    rule_of = {f: (c, rule, fs) for c, rule, fs in matched.values() for f in fs}
    for f, doc in plain.items():
        if NOT_A_SECRET.search(f):
            continue
        orphan = [(p, line) for p, v, line, _ in doc.leaves if v and ENC.match(v)]
        if orphan:
            out.append(Finding("error", "metadata", f, orphan[0][1], f"`{dotted(orphan[0][0])}` is encrypted, but the file has no sops block, so nobody can decrypt it",
                               "Restore the sops block from git."))
            continue
        if not configs:
            continue
        c, rule, same = rule_of.get(f, (None, None, []))
        found = secret_leaves(doc)
        done = sum(x in encrypted for x in same)
        usual = done >= 1 and done >= 2 * (len(same) - done)
        if found and rule:
            out.append(Finding("error" if usual or NAMED_SECRET.search(f) else "warning", "not-encrypted", f, found[0][1], f"this Kubernetes Secret is not encrypted, and rule {rule.index + 1} in {c.file} covers it",
                               f"Run `sops encrypt -i {f}`, and change the secret if it was pushed."))
        elif NAMED_SECRET.search(f) and (rule or done):
            out.append(Finding("error", "not-encrypted", f, None, "it is not encrypted, although its name says so", f"Run `sops encrypt -i {f}`, and change the secret if it was pushed."))
        elif rule and rule.pattern and usual:
            out.append(Finding("error", "not-encrypted", f, None, f"it is not encrypted, but {done} of the {len(same)} files that rule {rule.index + 1} in {c.file} matches are",
                               f"Run `sops encrypt -i {f}`, or make the path_regex narrower."))


def check_rules(configs, files, encrypted, out):
    for c in configs:
        inside = [f for f in files if c.inside(f) and Path(f).name != ".sops.yaml"]
        for r in c.rules:
            if r.regex and not any(r.regex.search(f[len(c.dir) + 1:] if c.dir else f) for f in inside):
                fix = ""
                if "*" in r.pattern:
                    glob = re.compile(glob_regex(r.pattern))
                    if hit := next((f for f in inside if glob.search(f)), None):
                        fix = f"This looks like a file pattern, but it is a regular expression. To match {hit}, write `{glob.pattern}`."
                out.append(Finding("error" if fix else "info", "unused-rule", c.file, r.line, f"rule {r.index + 1}: path_regex `{r.pattern}` matches no file", fix))


# ------------------------------------------------------------------ commands


def readers(root):
    """({key: [files it can read alone]}, {file: groups needed}, names)."""
    files = list_files(root)
    names, keys, needs = {}, {}, {}
    for f in files:
        if Path(f).name == ".sops.yaml":
            names.update(Config(root, f).names)
            continue
        text = read(root / f)
        if not text or "sops" not in text or "ENC[AES256_GCM" not in text:
            continue
        try:
            doc = parse(f, text)
        except Bad:
            continue
        if is_encrypted(doc):
            groups = file_groups(doc.metadata)
            needs[f] = (int(doc.metadata.get("shamir_threshold") or 0) or len(groups)) if len(groups) > 1 else 1
            for k in set().union(*groups):
                keys.setdefault(k, {})[f] = sum(k in g for g in groups)
    return keys, needs, names


def who(root, key, only):
    keys, needs, names = readers(root)
    label = lambda k: f"{names[k]} ({short(k)})" if k in names else short(k)
    if not key:
        for k, fs in sorted(keys.items(), key=lambda x: (-len(x[1]), names.get(x[0], x[0]))):
            alone = sum(n >= needs[f] for f, n in fs.items())
            print(f"{label(k)}: {len(fs)} of {len(needs)} files" + (f", {len(fs) - alone} of them only together with other keys" if alone < len(fs) else ""))
        return 0
    if Path(key).is_file():
        key = Path(key).read_text().strip()
        if "PRIVATE KEY" in key or "SECRET-KEY" in key:
            raise SystemExit("give the public key, not the private one")
    key = " ".join(key.split()[:2]) if key.startswith("ssh-") else key.strip()
    wanted = {key, *(k for k, n in names.items() if n == key), ssh_to_age(key)} - {None}
    found = {}
    for k, fs in keys.items():
        if k in wanted or k.startswith("ssh-") and " ".join(k.split()[:2]) in wanted or re.fullmatch(r"[0-9A-F]{16,}", key.upper()) and k.upper().endswith(key.upper()):
            found.update({f: max(n, found.get(f, 0)) for f, n in fs.items()})
    if missing := [f for f in only or [] if f not in needs]:
        raise SystemExit(f"not an encrypted file: {', '.join(missing)}")
    bad = 0
    for f in only or sorted(needs):
        can = found.get(f, 0) >= needs[f]
        bad += not can
        print(f"{'yes' if can else 'NO '}  {f}" + ("" if can or not found.get(f) else "  (only together with other keys)"))
    return 1 if bad and only else 0


def report(findings, count, fmt):
    if fmt == "json":
        return json.dumps([f._asdict() for f in findings], indent=2)
    if fmt == "github":  # annotations on the lines of a pull request
        esc = lambda s: s.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
        prop = lambda s: esc(s).replace(":", "%3A").replace(",", "%2C")
        return "\n".join(f"::{'notice' if f.level == 'info' else f.level} file={prop(f.file)}{f',line={f.line}' if f.line else ''},title=sopsproof {f.code}::{esc((f.message + '. ' + f.fix).strip())}" for f in findings)
    out = []
    for f in findings:
        out.append(f"{f.level.upper()} [{f.code}] {f.file}{f':{f.line}' if f.line else ''}\n  {f.message}" + (f"\n  {f.fix}" if f.fix else "") + "\n")
    n = lambda level: sum(f.level == level for f in findings)
    s = lambda k, w: f"{k} {w}{'' if k == 1 else 's'}"
    return "\n".join([*out, f"{s(n('error'), 'error')}, {s(n('warning'), 'warning')} in {s(count, 'encrypted file')}"])


def main(argv=None):
    p = argparse.ArgumentParser(prog="sopsproof", description=__doc__.splitlines()[0])
    sub = p.add_subparsers(dest="command", required=True)
    c = sub.add_parser("check", help="find what is wrong")
    c.add_argument("files", nargs="*", help="only these files, for example from pre-commit")
    c.add_argument("--format", choices=["text", "json", "github"], default="text")
    w = sub.add_parser("who", help="list who can read the files, or what one key can read")
    w.add_argument("key", nargs="?", help="an age recipient, SSH public key (or its file), PGP fingerprint, or a name from .sops.yaml")
    w.add_argument("files", nargs="*", help="exit with 1 unless the key can read all of these")
    for x in (c, w):
        x.add_argument("-C", dest="root", default=".", help="the repository (default: the current one)")
    args = p.parse_args(argv)
    here = Path(args.root).resolve()
    top = git(here, "rev-parse", "--show-toplevel")
    root = Path(top.rstrip("\n")) if top else here
    only = []
    for f in args.files:
        path = Path(os.path.abspath(here / f))
        if not path.is_relative_to(root):
            raise SystemExit(f"{f} is outside {root}")
        only.append(path.relative_to(root).as_posix())
    if args.command == "who":
        return who(root, args.key, only)
    findings, count = check(root, only)
    print(report(findings, count, args.format))
    return 1 if any(f.level == "error" for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
