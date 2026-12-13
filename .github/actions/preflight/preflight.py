#!/usr/bin/env python3
"""Privacy Automated Preflight: the GitHub Action's one file.

Runs inside the customer's own GitHub on a proposed change (pull request). It reads only the lines the change adds,
picks out NAMES, and sends only those names to Privacy Automated:

    keys        names of keys and settings (OPENAI_API_KEY), never their values
    hosts       web addresses, the host only (api.openai.com), never the path or query
    packages    software packages the change adds (npm `openai`, PyPI `anthropic`)
    fields      names of new database fields (diagnosis, date_of_birth)
    regions     cloud regions a database or file store is set up in (ap-south-1), with the kind of store

With them it sends the repository's name, the change's number, its commit id, and the owners its owners file
(CODEOWNERS) names for the files where each name was found. It never sends a value, a secret, a file, a file name or
a line of code. Every request it makes is printed to the job log (``--show``) so a reviewer can see what left.

Privacy Automated answers with the note. File names never leave GitHub: the note marks where a name was found with
``{{where:<kind>:<name>}}`` and this script fills in the file links itself.

Standard library only, Python 3.9 or later, and the ``git`` command the GitHub runner already has.
"""

from __future__ import annotations

import fnmatch
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field

VERSION = "0.1.0"
MARK = "<!-- privacy-automated-preflight -->"
DEFAULT_URL = "https://app.privacyautomated.ai/api/preflight/v1/changes"
WAIT_AT_MOST = 120  # seconds in all spent waiting when Privacy Automated says "slow down" (a note within 2 minutes)
LIMIT = 2000  # names of each kind sent at most; past it the request says how many were left out


# --- Reading the change -------------------------------------------------------------------------------------------


@dataclass
class Found:
    """The names found, each with the files it was found in (kept here, never sent)."""

    keys: dict[str, set[str]] = field(default_factory=dict)
    hosts: dict[str, set[str]] = field(default_factory=dict)
    packages: dict[tuple[str, str], set[str]] = field(default_factory=dict)
    fields: dict[str, set[str]] = field(default_factory=dict)
    regions: dict[tuple[str, str, str], set[str]] = field(default_factory=dict)

    def add(self, kind: str, name, path: str) -> None:
        getattr(self, kind).setdefault(name, set()).add(path)

    def empty(self) -> bool:
        return not (self.keys or self.hosts or self.packages or self.fields or self.regions)


def added_lines(diff: str) -> dict[str, list[str]]:
    """file path -> the lines the change adds to it, from ``git diff --unified=0``."""
    out: dict[str, list[str]] = {}
    path = None
    for line in diff.splitlines():
        if line.startswith("+++ "):
            p = line[4:]
            path = None if p == "/dev/null" else p[2:] if p.startswith("b/") else p
            if path is not None:
                out.setdefault(path, [])
        elif line.startswith("+") and not line.startswith("+++") and path is not None:
            out[path].append(line[1:])
    return out


# Keys and settings: in configuration files every key on an added line; in code only names read from the
# environment, so a constant named MAX_RETRIES in code is never sent.
ENV_FILE = re.compile(r"(^|/)\.env(\.[\w.-]+)?$|\.env\.(example|sample|template)$", re.I)
CONFIG_FILE = re.compile(r"\.(ya?ml|toml|ini|cfg|conf|properties|tfvars)$|(^|/)(app|values|config|settings)[\w.-]*\.json$",
                         re.I)
ENV_LINE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*=")
CONFIG_KEY = re.compile(r"^\s*-?\s*[\"']?([A-Za-z_][A-Za-z0-9_.-]*)[\"']?\s*[:=]")
CODE_ENV = [
    re.compile(r"os\.environ(?:\.get)?\s*[\[(]\s*[\"']([A-Za-z_][A-Za-z0-9_]*)[\"']"),
    re.compile(r"os\.getenv\(\s*[\"']([A-Za-z_][A-Za-z0-9_]*)[\"']"),
    re.compile(r"process\.env\.([A-Za-z_][A-Za-z0-9_]*)"),
    re.compile(r"process\.env\[\s*[\"']([A-Za-z_][A-Za-z0-9_]*)[\"']"),
    re.compile(r"import\.meta\.env\.([A-Za-z_][A-Za-z0-9_]*)"),
    re.compile(r"\bENV\[\s*[\"']([A-Za-z_][A-Za-z0-9_]*)[\"']"),
    re.compile(r"\bENV\.fetch\(\s*[\"']([A-Za-z_][A-Za-z0-9_]*)[\"']"),
    re.compile(r"os\.Getenv\(\s*\"([A-Za-z_][A-Za-z0-9_]*)\""),
    re.compile(r"System\.getenv\(\s*\"([A-Za-z_][A-Za-z0-9_]*)\""),
    re.compile(r"Environment\.GetEnvironmentVariable\(\s*\"([A-Za-z_][A-Za-z0-9_]*)\""),
    re.compile(r"\$\{\{\s*secrets\.([A-Za-z_][A-Za-z0-9_]*)\s*\}\}"),
]
# A config key is sent only when it looks like a setting for something outside: upper case with a separator, or a
# name holding a key word. Ordinary YAML keys (name, image, steps) are not sent.
KEYISH = re.compile(r"(key|token|secret|password|dsn|url|endpoint|host|api)", re.I)

HOST = re.compile(r"\b(?:https?|wss?)://([A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+)")
NOT_A_HOST = re.compile(r"(^|\.)(localhost|example\.(com|org|net)|test|invalid|local|internal)$|^\d+\.\d+\.\d+\.\d+$")

# Fields: new columns in migrations and models.
FIELD_PATTERNS = [
    re.compile(r"\bADD\s+(?:COLUMN\s+)?(?:IF\s+NOT\s+EXISTS\s+)?[\"`\[]?([A-Za-z_][A-Za-z0-9_]*)[\"`\]]?\s+[A-Za-z]", re.I),
    re.compile(r"\badd_column\s*\(?\s*:\w+\s*,\s*:([A-Za-z_][A-Za-z0-9_]*)"),
    re.compile(r"\bt\.(?:string|text|integer|bigint|float|decimal|boolean|date|datetime|timestamp|json|jsonb|uuid|binary|references)\s+:([A-Za-z_][A-Za-z0-9_]*)"),
    re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*models\.\w+Field\("),
    re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?::\s*Mapped\[[^\]]*\]\s*)?=\s*(?:sa\.|db\.)?(?:Column|mapped_column)\("),
    re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*:\s*Mapped\["),
    re.compile(r"migrations\.AddField\([^)]*name\s*=\s*[\"']([A-Za-z_][A-Za-z0-9_]*)[\"']"),
]
SQL_FILE = re.compile(r"\.sql$", re.I)
SQL_COLUMN = re.compile(r"^\s*[\"`\[]?([A-Za-z_][A-Za-z0-9_]*)[\"`\]]?\s+(?:varchar|character|char|text|int|integer|bigint|smallint|serial|bigserial|numeric|decimal|real|double|float|bool|boolean|date|time|timestamp|timestamptz|json|jsonb|uuid|bytea|blob|enum|inet)\b", re.I)
SQL_NOT_A_COLUMN = {"primary", "constraint", "unique", "foreign", "check", "key", "index", "create", "alter", "table"}
PRISMA_FILE = re.compile(r"\.prisma$")
PRISMA_FIELD = re.compile(r"^\s+([A-Za-z_][A-Za-z0-9_]*)\s+[A-Z][A-Za-z0-9]*(\[\])?\??(\s|$)")
TYPEORM_COLUMN = re.compile(r"@(?:Column|PrimaryColumn)\b")
TS_PROPERTY = re.compile(r"^\s*(?:public\s+|private\s+|readonly\s+)*([A-Za-z_][A-Za-z0-9_]*)[!?]?\s*:")
SCHEMA_FILE = re.compile(r"(schema[\w.-]*\.json|openapi[\w.-]*\.(ya?ml|json)|swagger[\w.-]*\.(ya?ml|json))$", re.I)
SCHEMA_PROPERTY = re.compile(r"^\s*[\"']?([A-Za-z_][A-Za-z0-9_]*)[\"']?\s*:\s*(\{|$)")
SCHEMA_WORDS = {"properties", "type", "items", "required", "components", "schemas", "paths", "definitions",
                "allOf", "anyOf", "oneOf", "responses", "content", "parameters", "requestBody", "example", "examples"}

# Regions. AWS is read with the kind of store set up near it; Google Cloud is sent as seen.
AWS_REGION = re.compile(r"\b((?:us|eu|ap|ca|sa|me|af|il|mx)-(?:north|south|east|west|central|northeast|southeast|northwest|southwest)-\d)\b")
GCP_REGION = re.compile(r"\b((?:asia|europe|us|northamerica|southamerica|australia|me|africa)-(?:north|south|east|west|central|northeast|southeast|northwest|southwest)\d)\b")
INFRA_FILE = re.compile(r"\.(tf|tfvars|hcl|ya?ml|json|ts|py|go)$", re.I)
DATABASE_WORDS = re.compile(r"aws_db_instance|aws_rds_cluster|aws_dynamodb_table|aws_docdb|aws_redshift|aws_neptune|"
                            r"aws_elasticache|AWS::RDS::|AWS::DynamoDB::|AWS::DocDB::|AWS::Redshift::|DatabaseInstance|"
                            r"DatabaseCluster|dynamodb\.Table|rds\.|google_sql_database|google_spanner|google_bigquery_dataset|"
                            r"google_firestore", re.I)
STORE_WORDS = re.compile(r"aws_s3_bucket|AWS::S3::Bucket|s3\.Bucket|aws_efs_file_system|google_storage_bucket", re.I)

# Packages: manifest files, read whole at both ends of the change (here, on the runner) and compared.
NPM_SECTIONS = ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies")
REQ_LINE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*(?:[<>=!~;@ ]|$)")
PYPROJECT_DEP = re.compile(r"^\s*[\"']([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*[<>=!~;\"' ]")
POETRY_DEP = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*=\s*[\"{]")
GO_REQ = re.compile(r"^\s*(?:require\s+)?([a-z0-9.-]+\.[a-z]{2,}/[^\s]+)\s+v\d")
GEM = re.compile(r"^\s*gem\s+[\"']([A-Za-z0-9_.-]+)[\"']")
CARGO_DEP = re.compile(r"^\s*([A-Za-z0-9_-]+)\s*=\s*[\"{]")


def _pypi(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def read_keys(path: str, lines: list[str], found: Found) -> None:
    is_env = bool(ENV_FILE.search(path))
    is_config = bool(CONFIG_FILE.search(path))
    for line in lines:
        if is_env:
            m = ENV_LINE.match(line)
            if m:
                found.add("keys", m.group(1), path)
            continue
        for pat in CODE_ENV:
            for m in pat.finditer(line):
                found.add("keys", m.group(1), path)
        if is_config:
            m = CONFIG_KEY.match(line)
            if m:
                k = m.group(1)
                if (re.fullmatch(r"[A-Z][A-Z0-9]*([_.-][A-Z0-9]+)+", k) or KEYISH.search(k)) and len(k) > 2:
                    found.add("keys", k, path)


def read_hosts(path: str, lines: list[str], found: Found) -> None:
    for line in lines:
        for m in HOST.finditer(line):
            h = m.group(1).lower().rstrip(".")
            if not NOT_A_HOST.search(h):
                found.add("hosts", h, path)


def read_fields(path: str, lines: list[str], found: Found) -> None:
    sql = bool(SQL_FILE.search(path))
    prisma = bool(PRISMA_FILE.search(path))
    schema = bool(SCHEMA_FILE.search(path))
    column_next = False
    for line in lines:
        for pat in FIELD_PATTERNS:
            m = pat.search(line)
            if m:
                found.add("fields", m.group(1), path)
        if sql:
            m = SQL_COLUMN.match(line)
            if m and m.group(1).lower() not in SQL_NOT_A_COLUMN:
                found.add("fields", m.group(1), path)
        if prisma:
            m = PRISMA_FIELD.match(line)
            if m and m.group(1) not in ("model", "enum", "datasource", "generator"):
                found.add("fields", m.group(1), path)
        if path.endswith((".ts", ".tsx")):
            if TYPEORM_COLUMN.search(line):
                column_next = True
                m = TS_PROPERTY.match(line.split(")", 1)[-1])
                if m and "@" not in m.group(0):
                    found.add("fields", m.group(1), path)
                    column_next = False
                continue
            if column_next:
                m = TS_PROPERTY.match(line)
                if m:
                    found.add("fields", m.group(1), path)
                column_next = False
        if schema:
            m = SCHEMA_PROPERTY.match(line)
            if m and m.group(1) not in SCHEMA_WORDS and not m.group(1).startswith("x-"):
                found.add("fields", m.group(1), path)


def read_regions(path: str, lines: list[str], found: Found) -> None:
    if not INFRA_FILE.search(path):
        return
    text = "\n".join(lines)
    kind = "database" if DATABASE_WORDS.search(text) else "file store" if STORE_WORDS.search(text) else "other"
    for m in AWS_REGION.finditer(text):
        found.add("regions", ("aws", m.group(1), kind), path)
    for m in GCP_REGION.finditer(text):
        found.add("regions", ("gcp", m.group(1), kind), path)


def npm_deps(text: str | None) -> set[str]:
    try:
        doc = json.loads(text or "{}")
    except ValueError:
        return set()
    return {n for s in NPM_SECTIONS for n in (doc.get(s) or {}) if isinstance(doc.get(s), dict)}


def line_deps(text: str | None, kind: str) -> set[tuple[str, str]]:
    out: set[tuple[str, str]] = set()
    section = ""
    for line in (text or "").splitlines():
        s = line.split("#", 1)[0] if kind != "go" else line.split("//", 1)[0]
        if kind in ("pyproject", "cargo") and re.match(r"^\s*\[", s):
            section = s.strip()
            continue
        if kind == "requirements":
            if s.strip().startswith(("-", "git+", "http")):
                continue
            m = REQ_LINE.match(s)
            if m:
                out.add(("pypi", _pypi(m.group(1))))
        elif kind == "pyproject":
            m = PYPROJECT_DEP.match(s)
            if m and ("dependencies" in section or section in ("[project]", "") or "optional-dependencies" in section
                      or "dependency-groups" in section):
                out.add(("pypi", _pypi(m.group(1))))
            m = POETRY_DEP.match(s)
            if m and "poetry" in section and "dependencies" in section and m.group(1).lower() != "python":
                out.add(("pypi", _pypi(m.group(1))))
        elif kind == "pipfile":
            m = POETRY_DEP.match(s)
            if m and m.group(1).lower() != "python":
                out.add(("pypi", _pypi(m.group(1))))
        elif kind == "go":
            m = GO_REQ.match(s)
            if m:
                out.add(("go", m.group(1)))
        elif kind == "gem":
            m = GEM.match(s)
            if m:
                out.add(("rubygems", m.group(1)))
        elif kind == "cargo":
            m = CARGO_DEP.match(s)
            if m and "dependencies" in section:
                out.add(("crates", m.group(1)))
    return out


def manifest_kind(path: str) -> str | None:
    base = path.rsplit("/", 1)[-1]
    if base == "package.json":
        return "npm"
    if re.fullmatch(r"requirements[\w.-]*\.(txt|in)", base):
        return "requirements"
    return {"pyproject.toml": "pyproject", "Pipfile": "pipfile", "go.mod": "go", "Gemfile": "gem",
            "Cargo.toml": "cargo"}.get(base)


def read_packages(path: str, before: str | None, after: str | None, found: Found) -> None:
    kind = manifest_kind(path)
    if kind is None:
        return
    if kind == "npm":
        for n in sorted(npm_deps(after) - npm_deps(before)):
            found.add("packages", ("npm", n), path)
        return
    for p in sorted(line_deps(after, kind) - line_deps(before, kind)):
        found.add("packages", p, path)


def read_change(diff: str, show_file=lambda rev, path: None) -> Found:
    """Everything the change adds, as names. ``show_file(rev, path)`` reads a manifest at the base ("base") or head
    ("head") of the change, here on the runner."""
    found = Found()
    for path, lines in added_lines(diff).items():
        read_keys(path, lines, found)
        read_hosts(path, lines, found)
        read_fields(path, lines, found)
        read_regions(path, lines, found)
        if manifest_kind(path):
            read_packages(path, show_file("base", path), show_file("head", path), found)
    return found


# --- Owners -------------------------------------------------------------------------------------------------------


def parse_codeowners(text: str | None) -> list[tuple[str, list[str]]]:
    rules = []
    for line in (text or "").splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        rules.append((parts[0], [p for p in parts[1:] if p.startswith("@") or "@" in p]))
    return rules


def _matches(pattern: str, path: str) -> bool:
    p = pattern
    if p.startswith("/"):
        p = p[1:]
        anchored = True
    else:
        anchored = "/" in p.rstrip("/")
    if p.endswith("/"):
        p += "**"
    if p == "*":
        return True
    regex = re.escape(p).replace(r"\*\*", "\0").replace(r"\*", "[^/]*").replace(r"\?", "[^/]").replace("\0", ".*")
    if anchored:
        return re.fullmatch(regex + "(/.*)?", path) is not None
    return re.search(r"(^|/)" + regex + "(/.*)?$", path) is not None or fnmatch.fnmatch(path.rsplit("/", 1)[-1], p)


def owners_of(rules: list[tuple[str, list[str]]], path: str) -> list[str]:
    """The last matching rule wins, as GitHub reads the file."""
    out: list[str] = []
    for pattern, owners in rules:
        if _matches(pattern, path):
            out = owners
    return out


# --- What is sent -------------------------------------------------------------------------------------------------


def request_body(found: Found, *, repository: str, change: int, commit: str, base: str,
                 rules: list[tuple[str, list[str]]], topics: list[str] | None = None,
                 public: bool = False) -> dict:
    def owners(paths: set[str]) -> list[str]:
        return sorted({o for p in paths for o in owners_of(rules, p)})

    def cap(items: list[dict]) -> list[dict]:
        return items[:LIMIT]

    names = {
        "keys": cap([{"name": k, "owners": owners(v)} for k, v in sorted(found.keys.items())]),
        "hosts": cap([{"name": k, "owners": owners(v)} for k, v in sorted(found.hosts.items())]),
        "packages": cap([{"registry": r, "name": n, "owners": owners(v)}
                         for (r, n), v in sorted(found.packages.items())]),
        "fields": cap([{"name": k, "owners": owners(v)} for k, v in sorted(found.fields.items())]),
        "regions": cap([{"cloud": c, "region": r, "store": s, "owners": owners(v)}
                        for (c, r, s), v in sorted(found.regions.items())]),
    }
    left_out = {k: n - LIMIT for k, n in (("keys", len(found.keys)), ("hosts", len(found.hosts)),
                                          ("packages", len(found.packages)), ("fields", len(found.fields)),
                                          ("regions", len(found.regions))) if n > LIMIT}
    body = {"v": 1, "action": VERSION, "repository": repository, "change": change, "commit": commit, "base": base,
            "public": public, "topics": list(topics or [])[:20], "names": names}
    if left_out:
        body["left_out"] = left_out
    return body


WHERE = re.compile(r"\{\{where:(keys|hosts|packages|fields|regions):([^}]*)\}\}")


def fill_where(note: str, found: Found, link) -> str:
    """Put the file links into the note, here on the runner. ``link(path)`` makes a link to a file in the change."""
    def paths(kind: str, name: str) -> set[str]:
        table = getattr(found, kind)
        if kind == "packages":
            return next((v for (r, n), v in table.items() if f"{r}/{n}" == name or n == name), set())
        if kind == "regions":
            return set().union(*[v for (c, r, s), v in table.items() if r == name]) if table else set()
        return table.get(name, set())

    def one(m: re.Match) -> str:
        ps = sorted(paths(m.group(1), m.group(2)))
        if not ps:
            return ""
        shown = ", ".join(link(p) for p in ps[:3]) + (f" and {len(ps) - 3} more" if len(ps) > 3 else "")
        return f" (in {shown})"

    return WHERE.sub(one, note)


# --- Never a value ---------------------------------------------------------------------------------------------------

# The shapes Privacy Automated's reader refuses (reader/arvaken_submission/secrets.py), and a long random string. A
# request holding any of them is not sent at all; Privacy Automated refuses it too.
SECRET_SHAPES = (
    ("an Anthropic API key", re.compile(r"sk-ant-[A-Za-z0-9_\-]{8,}")),
    ("an OpenAI-style API key", re.compile(r"\bsk-[A-Za-z0-9]{20,}")),
    ("an AWS access key id", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
    ("a GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}")),
    ("a Google API key", re.compile(r"\bAIza[A-Za-z0-9_\-]{30,}")),
    ("a Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
    ("a private key block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("a JSON web token", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}")),
    ("a long random string", re.compile(r"(?=[A-Za-z0-9+/]*[a-z])(?=[A-Za-z0-9+/]*[A-Z])(?=[A-Za-z0-9+/]*[0-9])"
                                        r"[A-Za-z0-9+/]{24,}")),
)


def looks_like_a_value(name: str) -> str | None:
    for what, pattern in SECRET_SHAPES:
        if pattern.search(name):
            return what
    return None


def drop_values(found: Found) -> list[str]:
    """Take out any name that looks like a value (a key pasted where a name should be). Returns what was taken out,
    described, never the name itself."""
    dropped: list[str] = []
    for kind in ("keys", "hosts", "fields"):
        table = getattr(found, kind)
        for name in list(table):
            what = looks_like_a_value(name)
            if what:
                del table[name]
                dropped.append(f"a {kind[:-1]} that looks like {what}")
    for key in list(found.packages):
        what = looks_like_a_value(key[1])
        if what:
            del found.packages[key]
            dropped.append(f"a package that looks like {what}")
    return dropped


# --- Talking to Privacy Automated and to GitHub ------------------------------------------------------------------


class NoAnswer(Exception):
    pass


def send(url: str, key: str, body: dict, *, sleep=time.sleep, opener=urllib.request.urlopen) -> dict:
    """POST the names; on "slow down" (429 or 503) wait as told and try again, WAIT_AT_MOST seconds in all."""
    data = json.dumps(body).encode()
    waited = 0.0
    while True:
        req = urllib.request.Request(url, data=data, method="POST", headers={
            "Authorization": f"Bearer {key}", "Content-Type": "application/json",
            "User-Agent": f"privacy-automated-preflight/{VERSION}"})
        try:
            with opener(req, timeout=60) as r:
                return json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            if e.code in (429, 503):
                try:
                    wait = float(e.headers.get("Retry-After") or 10)
                except ValueError:
                    wait = 10.0
                wait = max(1.0, min(wait, 60.0))
                if waited + wait > WAIT_AT_MOST:
                    raise NoAnswer("it asked us to slow down for longer than two minutes") from e
                sleep(wait)
                waited += wait
                continue
            try:
                reason = json.loads(e.read() or b"{}").get("detail", {})
                reason = reason.get("message") if isinstance(reason, dict) else str(reason)
            except ValueError:
                reason = ""
            raise NoAnswer(reason or f"it answered {e.code}") from e
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            raise NoAnswer("it could not be reached") from e


def github(method: str, path: str, token: str, body: dict | None = None) -> object:
    api = os.environ.get("GITHUB_API_URL", "https://api.github.com")
    req = urllib.request.Request(f"{api}{path}", method=method, data=json.dumps(body).encode() if body else None,
                                 headers={"Authorization": f"Bearer {token}",
                                          "Accept": "application/vnd.github+json",
                                          "X-GitHub-Api-Version": "2022-11-28",
                                          "User-Agent": f"privacy-automated-preflight/{VERSION}"})
    with urllib.request.urlopen(req, timeout=30) as r:
        raw = r.read()
    return json.loads(raw) if raw else None


def write_note(repo: str, number: int, token: str, note: str | None) -> None:
    """One note per change: update ours, or add it; with nothing to say, take an earlier note away."""
    ours = None
    page = 1
    while ours is None:
        got = github("GET", f"/repos/{repo}/issues/{number}/comments?per_page=100&page={page}", token) or []
        ours = next((c for c in got if MARK in (c.get("body") or "")), None)
        if len(got) < 100:
            break
        page += 1
    if note:
        body = f"{MARK}\n{note}"
        if ours:
            github("PATCH", f"/repos/{repo}/issues/comments/{ours['id']}", token, {"body": body})
        else:
            github("POST", f"/repos/{repo}/issues/{number}/comments", token, {"body": body})
    elif ours:
        github("DELETE", f"/repos/{repo}/issues/comments/{ours['id']}", token)


def summary(text: str) -> None:
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if path:
        with open(path, "a", encoding="utf-8") as f:
            f.write(text + "\n")
    print(text)


CANNOT_SEE = ("This reads the names in a planned change. It does not read your data. It can miss a vendor or a field "
              "whose name gives nothing away.")


def git(*args: str) -> str:
    return subprocess.run(["git", *args], check=True, capture_output=True, text=True).stdout


def git_show(rev: str, path: str) -> str | None:
    try:
        return git("show", f"{rev}:{path}")
    except subprocess.CalledProcessError:
        return None


def main() -> int:
    event = json.load(open(os.environ["GITHUB_EVENT_PATH"], encoding="utf-8"))
    pr = event.get("pull_request")
    if not pr:
        summary("Privacy Automated Preflight runs on proposed changes (pull requests) only. Nothing was checked.")
        return 0
    repo = os.environ["GITHUB_REPOSITORY"]
    number, head, base = int(pr["number"]), pr["head"]["sha"], pr["base"]["sha"]
    key = os.environ.get("PRIVACY_AUTOMATED_KEY", "").strip()
    token = os.environ.get("GITHUB_TOKEN", "")
    url = os.environ.get("PRIVACY_AUTOMATED_URL", "").strip() or DEFAULT_URL
    server = os.environ.get("GITHUB_SERVER_URL", "https://github.com")

    def fail(reason: str) -> int:
        note = (f"**Privacy Automated could not check this change:** {reason}. Nothing is blocked. "
                f"Run this check again to try again.\n\n_{CANNOT_SEE}_")
        summary(note)
        if token:
            try:
                write_note(repo, number, token, note)
            except Exception as e:  # noqa: BLE001 - the job log still says why
                print(f"Could not write the note on the change: {e}")
        return 0

    head_repo = ((pr.get("head") or {}).get("repo") or {}).get("full_name")
    if head_repo and head_repo != repo:
        # GitHub gives a fork's run no secrets and a read-only token: nothing is sent and nothing is written
        summary("Privacy Automated Preflight: not checked. A change from a fork gets no key, so nothing was sent. "
                "Nothing is blocked.")
        return 0
    if not key:
        return fail("the secret PRIVACY_AUTOMATED_KEY is not set in this repository")
    try:
        merge_base = git("merge-base", base, head).strip()
        diff = git("diff", "--unified=0", "--no-color", "--no-ext-diff", f"{merge_base}..{head}")
    except subprocess.CalledProcessError:
        return fail("the change could not be read (check the repository out with fetch-depth: 0)")
    revs = {"base": merge_base, "head": head}
    found = read_change(diff, lambda which, path: git_show(revs[which], path))
    rules = parse_codeowners(next((t for p in (".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS")
                                   if (t := git_show(head, p)) is not None), None))
    dropped = drop_values(found)
    if dropped:
        return fail("this change holds " + "; ".join(sorted(set(dropped))) + ", where a name should be. "
                    "Nothing was sent")
    repo_info = event.get("repository") or {}
    body = request_body(found, repository=repo, change=number, commit=head, base=merge_base, rules=rules,
                        topics=[str(t) for t in repo_info.get("topics") or []],
                        public=not bool(repo_info.get("private", True)))
    print("What leaves GitHub (the whole request, apart from the key):")
    print(json.dumps(body, indent=2))
    try:
        answer = send(url, key, body)
    except NoAnswer as e:
        return fail(str(e))
    note = answer.get("note") or ""

    def link(path: str) -> str:
        return f"[`{path}`]({server}/{repo}/blob/{head}/{path})"

    note = fill_where(note, found, link)
    if token:
        try:
            write_note(repo, number, token, note or None)
        except Exception as e:  # noqa: BLE001
            summary(f"Privacy Automated answered, but the note could not be written on the change: {e}")
    summary(note or "Privacy Automated Preflight: checked, nothing found.")
    if answer.get("hold"):
        summary(answer.get("hold_line") or "This change is held until your privacy lead has looked.")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
