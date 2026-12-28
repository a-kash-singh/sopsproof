// Written by build_demo.py
const DEMO = [
 {
  "title": "Remove a person",
  "why": "Bob left and was taken out of .sops.yaml. Their key can still open the file.",
  "before": {
   "file": "secrets/db.yaml",
   "text": "user: ENC[AES256_GCM,data:RCNQMg==...]\npassword: ENC[AES256_GCM,data:qnx3vHhR...]\nsops:\n  # can be read by alice and bob",
   "findings": [
    {
     "level": "error",
     "code": "old-keys",
     "file": "secrets/db.yaml",
     "line": null,
     "message": "its keys differ from rule 1 in .sops.yaml: age1pq1rxd2rmqqnx7e43ewp9rak...hx7v05ypgyax can still read it and web1 (age1pq1saspw7hsfr3hnzuzsw39f...8vp5xc3j28cq) can not read it yet",
     "fix": "Run `sops updatekeys secrets/db.yaml`. Then run `sops rotate -i secrets/db.yaml` and change the secrets: old versions stay readable for a removed key."
    }
   ]
  },
  "how": "Run sops updatekeys, then change the secrets, because Bob may have kept a copy.",
  "after": {
   "file": "secrets/db.yaml",
   "text": "user: ENC[AES256_GCM,data:OWOVqw==...]\npassword: ENC[AES256_GCM,data:hkdcqC1o...]\nsops:\n  # can be read by alice and web1",
   "findings": []
  }
 },
 {
  "title": "Forget to encrypt",
  "why": "A new file next to encrypted ones, committed as it is.",
  "before": {
   "file": "secrets/api.yaml",
   "text": "token: not-a-real-token",
   "findings": [
    {
     "level": "error",
     "code": "not-encrypted",
     "file": "secrets/api.yaml",
     "line": null,
     "message": "it is not encrypted, but 2 of the 3 files that rule 1 in .sops.yaml matches are",
     "fix": "Run `sops encrypt -i secrets/api.yaml`, or make the path_regex narrower."
    }
   ]
  },
  "how": "Encrypt it, and change the secret if it was pushed.",
  "after": {
   "file": "secrets/api.yaml",
   "text": "token: ENC[AES256_GCM,data:H1G9dA9p...]\nsops:\n  # can be read by alice and web1",
   "findings": []
  }
 },
 {
  "title": "Edit without sops",
  "why": "Someone changed one value in a text editor. Now sops can not decrypt the file.",
  "before": {
   "file": "secrets/mail.yaml",
   "text": "user: newsletter\npassword: ENC[AES256_GCM,data:SNKBy6d5...]\nsops:\n  # can be read by alice and web1",
   "findings": [
    {
     "level": "error",
     "code": "plain-value",
     "file": "secrets/mail.yaml",
     "line": 1,
     "message": "`user` is not encrypted, but the file says it is. sops can not decrypt this file",
     "fix": "Someone edited it without sops. Take the value out, add it again with `sops edit`, and change the secret if this was pushed."
    }
   ]
  },
  "how": "Make the change with sops edit.",
  "after": {
   "file": "secrets/mail.yaml",
   "text": "user: ENC[AES256_GCM,data:B2A82Q==...]\npassword: ENC[AES256_GCM,data:hakJ3NOF...]\nsops:\n  # can be read by alice and web1",
   "findings": []
  }
 },
 {
  "title": "Miss a field",
  "why": "The rule encrypts data, but this Secret uses stringData.",
  "before": {
   "file": "secrets/api.yaml",
   "text": "apiVersion: v1\nkind: Secret\nmetadata:\n    name: api\nstringData:\n    password: hunter2\nsops:\n  # can be read by alice",
   "findings": [
    {
     "level": "warning",
     "code": "clear-secret",
     "file": "secrets/api.yaml",
     "line": 6,
     "message": "`stringData.password` looks like a secret and is readable in the file",
     "fix": "encrypted_regex is `^data$`. Change it so that it covers this."
    }
   ]
  },
  "how": "Name both fields in the rule.",
  "after": {
   "file": "secrets/api.yaml",
   "text": "apiVersion: v1\nkind: Secret\nmetadata:\n    name: api\nstringData:\n    password: ENC[AES256_GCM,data:7cZqSYDh...]\nsops:\n  # can be read by alice",
   "findings": []
  }
 },
 {
  "title": "Write a glob",
  "why": "path_regex is a regular expression. This one looks like a file pattern and matches nothing.",
  "before": {
   "file": ".sops.yaml",
   "text": "creation_rules:\n  - path_regex: prod/*.yaml\n    age: age1pq1udd...",
   "findings": [
    {
     "level": "error",
     "code": "unused-rule",
     "file": ".sops.yaml",
     "line": 2,
     "message": "rule 1: path_regex `prod/*.yaml` matches no file",
     "fix": "This looks like a file pattern, but it is a regular expression. To match prod/web.yaml, write `prod/[^/]*\\.yaml$`."
    }
   ]
  },
  "how": "Write it as a regular expression.",
  "after": {
   "file": ".sops.yaml",
   "text": "creation_rules:\n  - path_regex: prod/[^/]*\\.yaml$\n    age: age1pq1udd...",
   "findings": []
  }
 }
];
