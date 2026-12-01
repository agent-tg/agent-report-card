#!/usr/bin/env python3
"""Agent Report Card scanner.

Reads a Claude Code and/or Codex setup and grades it. Read-only on your
setup: it only writes the report it makes. It never opens a network
connection. Python 3 standard library only.

Usage:
  python3 scan.py [--home DIR] [--project DIR] [--out DIR] [--json]
                  [--adjust -1|0|1] [--note TEXT ...] [--today YYYY-MM-DD]
"""

from __future__ import annotations

import argparse
import datetime as dt
import html
import json
import os
import re
import sys
import tempfile
from pathlib import Path

try:  # Python 3.11+
    import tomllib  # type: ignore
except Exception:  # pragma: no cover - older Python
    tomllib = None

VERSION = "0.1.2"
SKILL_DIR = Path(__file__).resolve().parent.parent
MAX_READ = 2_000_000  # bytes; larger files are only measured, not read in full

WEIGHTS = {"rules": 30, "context": 20, "memory": 10, "safety": 25, "structure": 15}
CATEGORY_NAMES = {
    "rules": "Rules files",
    "context": "Context load",
    "memory": "Memory",
    "safety": "Safety",
    "structure": "Project setup",
}
LETTERS = ["A", "B", "C", "D", "F"]


# ---------------------------------------------------------------- helpers

def letter_for(score: float) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def shift_letter(letter: str, steps: int) -> str:
    """steps > 0 makes the grade better (toward A)."""
    i = LETTERS.index(letter) - steps
    return LETTERS[max(0, min(len(LETTERS) - 1, i))]


def worse_of(a: str, b: str) -> str:
    return a if LETTERS.index(a) >= LETTERS.index(b) else b


def read_text(path: Path) -> str:
    try:
        with open(path, "rb") as fh:
            data = fh.read(MAX_READ)
        return data.decode("utf-8", errors="replace")
    except OSError:
        return ""


def load_json(path: Path):
    try:
        return json.loads(read_text(path)) if path.is_file() else None
    except (ValueError, OSError):
        return None


def _toml_scalar(val: str):
    val = val.strip()
    if val in ("true", "false"):
        return val == "true"
    if len(val) >= 2 and val[0] == val[-1] and val[0] in "\"'":
        return val[1:-1]
    try:
        return int(val)
    except ValueError:
        return val


def _toml_inline_tables(val: str) -> list:
    out = []
    for body in re.findall(r"\{([^{}]*)\}", val):
        item = {}
        for m in re.finditer(r"""([A-Za-z0-9_\-]+)\s*=\s*("[^"]*"|'[^']*'|[^,]+)""", body):
            item[m.group(1)] = _toml_scalar(m.group(2))
        out.append(item)
    return out


def _mini_toml(text: str) -> dict:
    """Small fallback for Python < 3.11. Reads only what this scanner needs:
    top-level keys, [tables], [[arrays of tables]] and one-line arrays of
    inline tables (used for disabled skills)."""
    out: dict = {}
    node: dict = out
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[["):
            parts = [x.strip().strip('"') for x in re.findall(r'"[^"]*"|[^.]+', line.strip("[] "))]
            parent = out
            for x in parts[:-1]:
                parent = parent.setdefault(x, {})
            lst = parent.setdefault(parts[-1], [])
            node = {}
            if isinstance(lst, list):
                lst.append(node)
            continue
        if line.startswith("["):
            parts = [x.strip().strip('"') for x in re.findall(r'"[^"]*"|[^.]+', line.strip("[] "))]
            node = out
            for x in parts:
                node = node.setdefault(x, {})
            continue
        m = re.match(r'^("?[A-Za-z0-9_\-]+"?)\s*=\s*(.+)$', line)
        if not m or not isinstance(node, dict):
            continue
        key, val = m.group(1).strip('"'), m.group(2).strip()
        if val.startswith("[") and "{" in val:
            node[key] = _toml_inline_tables(val)
        elif val.startswith("["):
            node[key] = [_toml_scalar(x) for x in val.strip("[]").split(",") if x.strip()]
        else:
            node[key] = _toml_scalar(val.split(" #", 1)[0])
    return out


def load_toml(path: Path):
    if not path.is_file():
        return None
    text = read_text(path)
    if tomllib is None:
        return _mini_toml(text)
    try:
        return tomllib.loads(text)
    except Exception:
        return _mini_toml(text)


def realpath(path: Path) -> str:
    try:
        return str(path.resolve())
    except OSError:
        return str(path)


def is_file(path: Path) -> bool:
    try:
        return path.is_file()
    except OSError:
        return False


def is_dir(path: Path) -> bool:
    try:
        return path.is_dir()
    except OSError:
        return False


def est_tokens(chars: int) -> int:
    return (chars + 3) // 4


class Pretty:
    """Turns real paths into display paths with ~ for the home folder."""

    def __init__(self, home: Path):
        self.home = str(home)

    def __call__(self, path) -> str:
        p = str(path)
        if self.home and (p == self.home or p.startswith(self.home + os.sep)):
            return "~" + p[len(self.home):]
        return p


# ---------------------------------------------------------------- secrets

SECRET_PATTERNS = [
    ("Anthropic key", re.compile(r"sk-ant-[A-Za-z0-9_\-]{20,}")),
    ("OpenAI-style key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}")),
    ("GitHub token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}")),
    ("GitHub token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{30,}")),
    ("Slack token", re.compile(r"\bxox[abposr]-[A-Za-z0-9\-]{10,}")),
    ("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("Stripe key", re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{20,}")),
    ("Private key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("1Password token", re.compile(r"\bops_[A-Za-z0-9_\-]{40,}")),
]
GENERIC_SECRET = re.compile(
    r"(?i)\b([A-Z0-9_\-]*(?:api[_\-]?key|secret|token|passwd|password|auth)[A-Z0-9_\-]*)"
    r"\b[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9_\-\.\/\+=]{20,})"
)
PLACEHOLDER_HINTS = ("your", "example", "xxxx", "placeholder", "changeme", "dummy", "redacted", "<", "${", "$(")


def looks_real(value: str) -> bool:
    low = value.lower()
    if any(h in low for h in PLACEHOLDER_HINTS):
        return False
    if len(set(value)) < 8:
        return False
    has_digit = any(c.isdigit() for c in value)
    has_alpha = any(c.isalpha() for c in value)
    if not (has_digit and has_alpha):
        return False
    if "/" in value and value.count("/") >= 2:  # looks like a path
        return False
    return True


def count_secrets(text: str) -> dict:
    """Returns {kind: count}. Never returns the values."""
    found: dict[str, int] = {}
    spans: list[tuple[int, int]] = []
    for kind, rx in SECRET_PATTERNS:
        for m in rx.finditer(text):
            if any(a <= m.start() < b for a, b in spans):
                continue
            if kind != "Private key" and not looks_real(m.group(0)):
                continue
            spans.append((m.start(), m.end()))
            found[kind] = found.get(kind, 0) + 1
    for m in GENERIC_SECRET.finditer(text):
        if any(a <= m.start(2) < b for a, b in spans):
            continue
        if looks_real(m.group(2)):
            spans.append((m.start(2), m.end(2)))
            found["Password or token"] = found.get("Password or token", 0) + 1
    return found


# ---------------------------------------------------------------- rules files

FILLER_PHRASES = [
    "best practices", "be careful", "make sure to", "as needed", "if possible",
    "when appropriate", "high quality", "high-quality", "be thorough", "do your best",
    "try to", "clean code", "you are an expert", "world-class", "it is important to",
    "please note", "as appropriate", "where necessary", "be helpful", "think step by step",
]
DATE_ISO = re.compile(r"\b(20\d\d)-(\d\d)-(\d\d)\b")
DATE_LONG = re.compile(
    r"\b(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Sept|Oct|Nov|Dec)[a-z]*\.? (\d{1,2}), (20\d\d)\b"
)
MONTHS = {m: i + 1 for i, m in enumerate(["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"])}
IMPORT_RX = re.compile(r"(?:^|\s)@((?:~|\.{1,2})?/?[\w\-./ ]+\.md)\b")
RULE_VERBS = re.compile(r"\b(always|never|do not|don't|must not|must)\s+([a-z][a-z\-]+)\s+([a-z][a-z\-]+)", re.I)


def normalize_line(line: str) -> str:
    s = line.strip().lower()
    s = re.sub(r"^[\-\*\+>#\d\.\)\s]+", "", s)
    s = re.sub(r"[`*_\[\]]", "", s)
    s = re.sub(r"\s+", " ", s).strip()
    return s


def analyze_rules_text(text: str, today: dt.date) -> dict:
    lines = text.splitlines()
    words = len(re.findall(r"\b\w+\b", text))
    normalized: list[str] = []
    in_code = False
    headings = 0
    code_blocks = 0
    for raw in lines:
        st = raw.strip()
        if st.startswith("```"):
            in_code = not in_code
            if in_code:
                code_blocks += 1
            continue
        if in_code:
            continue
        if st.startswith("#"):
            headings += 1
            continue
        if st.startswith("|") and set(st) <= set("|-: "):
            continue
        n = normalize_line(st)
        if len(n) >= 25:
            normalized.append(n)
    seen: dict[str, int] = {}
    for n in normalized:
        seen[n] = seen.get(n, 0) + 1
    dup_lines = sum(c - 1 for c in seen.values() if c > 1)

    low = text.lower()
    filler = sum(low.count(p) for p in FILLER_PHRASES)

    stale = 0
    newest = None
    for m in DATE_ISO.finditer(text):
        try:
            d = dt.date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
        except ValueError:
            continue
        newest = max(newest, d) if newest else d
        if (today - d).days > 365:
            stale += 1
    for m in DATE_LONG.finditer(text):
        try:
            d = dt.date(int(m.group(3)), MONTHS[m.group(1)[:3].lower()], int(m.group(2)))
        except (ValueError, KeyError):
            continue
        newest = max(newest, d) if newest else d
        if (today - d).days > 365:
            stale += 1

    always: set[str] = set()
    never: set[str] = set()
    for m in RULE_VERBS.finditer(text):
        verb = m.group(1).lower()
        stem = f"{m.group(2).lower()} {m.group(3).lower()}"
        if verb in ("always", "must"):
            always.add(stem)
        else:
            never.add(stem)

    return {
        "bytes": len(text.encode("utf-8")),
        "lines": len(lines),
        "words": words,
        "tokens": est_tokens(len(text)),
        "headings": headings,
        "code_blocks": code_blocks,
        "dup_lines": dup_lines,
        "filler": filler,
        "stale_dates": stale,
        "newest_date": newest.isoformat() if newest else None,
        "_normalized": sorted(set(normalized)),
        "_always": always,
        "_never": never,
    }


def find_rules_files(home: Path, project: Path) -> list[dict]:
    """Returns rules files the two tools would load, de-duplicated by real path."""
    cands: list[tuple[str, str, Path]] = []  # (label, host, path)
    cands.append(("Global CLAUDE.md", "claude", home / ".claude" / "CLAUDE.md"))
    cands.append(("Global AGENTS.md (Codex)", "codex", home / ".codex" / "AGENTS.md"))
    cands.append(("Global AGENTS.override.md (Codex)", "codex", home / ".codex" / "AGENTS.override.md"))
    if realpath(project) != realpath(home):
        cands.append(("Project CLAUDE.md", "claude", project / "CLAUDE.md"))
        cands.append(("Project .claude/CLAUDE.md", "claude", project / ".claude" / "CLAUDE.md"))
        cands.append(("Project CLAUDE.local.md", "claude", project / "CLAUDE.local.md"))
        cands.append(("Project AGENTS.md", "codex", project / "AGENTS.md"))
        # Parent folders between the project and home are also loaded by both tools.
        parent = project.parent
        hops = 0
        while hops < 6 and realpath(parent) != realpath(home) and parent != parent.parent:
            cands.append(("Parent folder CLAUDE.md", "claude", parent / "CLAUDE.md"))
            cands.append(("Parent folder .claude/CLAUDE.md", "claude", parent / ".claude" / "CLAUDE.md"))
            cands.append(("Parent folder AGENTS.md", "codex", parent / "AGENTS.md"))
            parent = parent.parent
            hops += 1

    files: dict[str, dict] = {}
    order: list[str] = []
    for label, host, path in cands:
        if not is_file(path):
            continue
        rp = realpath(path)
        if rp in files:
            files[rp]["hosts"].add(host)
            files[rp]["labels"].append(label)
            continue
        files[rp] = {"label": label, "labels": [label], "hosts": {host}, "path": path, "real": rp,
                     "scope": "global" if label.startswith("Global") else ("parent" if label.startswith("Parent") else "project")}
        order.append(rp)

    # One level of @imports (Claude feature).
    for rp in list(order):
        info = files[rp]
        if "claude" not in info["hosts"]:
            continue
        for m in IMPORT_RX.finditer(read_text(info["path"])):
            raw = m.group(1).strip()
            target = Path(os.path.expanduser(raw)) if raw.startswith("~") else (info["path"].parent / raw)
            if is_file(target):
                trp = realpath(target)
                if trp not in files:
                    files[trp] = {"label": "Imported rules file", "labels": ["Imported rules file"], "hosts": {"claude"},
                                  "path": target, "real": trp, "scope": info["scope"]}
                    order.append(trp)
    return [files[rp] for rp in order]


# ---------------------------------------------------------------- skills, plugins, MCP

def skill_description_chars(skill_md: Path) -> int:
    text = read_text(skill_md)[:20000]
    if not text.startswith("---"):
        return min(len(text), 300)
    end = text.find("\n---", 3)
    front = text[3:end if end > 0 else 2000]
    out: list[str] = []
    grab = False
    for line in front.splitlines():
        if line.startswith("description:"):
            out.append(line[len("description:"):].strip().strip(">|").strip())
            grab = True
            continue
        if grab:
            if line.startswith((" ", "\t")):
                out.append(line.strip())
            else:
                break
    return len(" ".join(out)) + 30  # plus the skill name and list overhead


def find_skill_files(root: Path, max_depth: int = 4, skip_hidden: bool = True) -> list[Path]:
    found: list[Path] = []
    if not is_dir(root):
        return found
    seen: set[str] = set()
    stack = [(root, 0)]
    while stack:
        d, depth = stack.pop()
        rp = realpath(d)
        if rp in seen:
            continue
        seen.add(rp)
        sk = d / "SKILL.md"
        if is_file(sk):
            found.append(sk)
            continue  # a skill folder does not hold more skills
        if depth >= max_depth:
            continue
        try:
            kids = sorted(os.listdir(d))
        except OSError:
            continue
        for k in kids:
            if skip_hidden and k.startswith("."):
                continue
            if k in ("node_modules", "__pycache__"):
                continue
            p = d / k
            if is_dir(p):
                stack.append((p, depth + 1))
    return sorted(found, key=str)


def count_md(dirpath: Path) -> int:
    if not is_dir(dirpath):
        return 0
    try:
        return sum(1 for k in os.listdir(dirpath) if k.endswith(".md") and is_file(dirpath / k))
    except OSError:
        return 0


def mcp_names_from(obj) -> list[str]:
    if isinstance(obj, dict):
        return sorted(str(k) for k in obj.keys())
    return []


def collect_claude(home: Path, project: Path, pretty: Pretty) -> dict:
    cdir = home / ".claude"
    present = is_dir(cdir) or is_file(home / ".claude.json")
    skills: list[dict] = []

    def add_skills(root: Path, source: str):
        for sk in find_skill_files(root, max_depth=2):
            skills.append({"name": sk.parent.name, "source": source, "chars": skill_description_chars(sk)})

    add_skills(cdir / "skills", "personal")
    if realpath(project) != realpath(home):
        add_skills(project / ".claude" / "skills", "project")

    commands = count_md(cdir / "commands") + (count_md(project / ".claude" / "commands") if realpath(project) != realpath(home) else 0)
    agents = count_md(cdir / "agents") + (count_md(project / ".claude" / "agents") if realpath(project) != realpath(home) else 0)

    # Settings (global, then project) - merged for permission checks.
    settings_files = []
    for label, p in (("Global settings.json", cdir / "settings.json"),
                     ("Global settings.local.json", cdir / "settings.local.json"),
                     ("Project .claude/settings.json", project / ".claude" / "settings.json"),
                     ("Project .claude/settings.local.json", project / ".claude" / "settings.local.json")):
        if realpath(project) == realpath(home) and label.startswith("Project"):
            continue
        data = load_json(p)
        if isinstance(data, dict):
            settings_files.append((label, p, data))

    enabled_plugins: list[str] = []
    for _, _, data in settings_files:
        ep = data.get("enabledPlugins")
        if isinstance(ep, dict):
            for k, v in ep.items():
                if v and k not in enabled_plugins:
                    enabled_plugins.append(k)
    enabled_plugins.sort()

    installed = load_json(cdir / "plugins" / "installed_plugins.json") or {}
    inst_map = installed.get("plugins", {}) if isinstance(installed, dict) else {}
    plugin_mcp: list[str] = []
    plugins_found = 0
    for key in enabled_plugins:
        entries = inst_map.get(key) or []
        if not isinstance(entries, list) or not entries:
            continue
        chosen = None
        for e in entries:
            if not isinstance(e, dict):
                continue
            if e.get("scope") == "user" or (e.get("scope") in ("project", "local") and realpath(Path(str(e.get("projectPath", "")))) == realpath(project)):
                chosen = e
                break
        if not chosen:
            continue
        ip = Path(str(chosen.get("installPath", "")))
        if not is_dir(ip):
            continue
        plugins_found += 1
        pname = key.split("@")[0]
        for sk in find_skill_files(ip / "skills", max_depth=2):
            skills.append({"name": sk.parent.name, "source": f"plugin:{pname}", "chars": skill_description_chars(sk)})
        commands += count_md(ip / "commands")
        agents += count_md(ip / "agents")
        pm = load_json(ip / ".mcp.json")
        if isinstance(pm, dict):
            plugin_mcp += [f"{pname}:{n}" for n in mcp_names_from(pm.get("mcpServers", pm))]

    # MCP servers: user config, project entry in user config, project .mcp.json.
    cj = load_json(home / ".claude.json") or {}
    mcp_blobs = []
    mcp: list[str] = []
    if isinstance(cj, dict):
        mcp += mcp_names_from(cj.get("mcpServers"))
        mcp_blobs.append(("~/.claude.json (MCP section)", cj.get("mcpServers") or {}))
        projs = cj.get("projects")
        if isinstance(projs, dict):
            pe = projs.get(str(project)) or projs.get(realpath(project))
            if isinstance(pe, dict):
                mcp += mcp_names_from(pe.get("mcpServers"))
                mcp_blobs.append(("~/.claude.json (project MCP section)", pe.get("mcpServers") or {}))
    pmj = load_json(project / ".mcp.json") if realpath(project) != realpath(home) else None
    if isinstance(pmj, dict):
        mcp += mcp_names_from(pmj.get("mcpServers"))
        mcp_blobs.append(("Project .mcp.json", pmj.get("mcpServers") or {}))
    for _, _, data in settings_files:
        mcp += mcp_names_from(data.get("mcpServers"))

    # Memory
    mem_dirs = []
    proj_root = cdir / "projects"
    if is_dir(proj_root):
        try:
            for k in sorted(os.listdir(proj_root)):
                md = proj_root / k / "memory"
                if is_dir(md):
                    mem_dirs.append(md)
        except OSError:
            pass
    # Match both the normalized input path and the physical directory.
    project_paths = {os.path.normpath(project), realpath(project)}
    project_mem_dirs = {
        realpath(proj_root / re.sub(r"[^A-Za-z0-9]", "-", p) / "memory")
        for p in project_paths
    }
    memory_counts = {realpath(md): count_md(md) for md in mem_dirs}
    project_mem_files = sum(memory_counts.get(md, 0) for md in project_mem_dirs)
    mem_files = sum(memory_counts.values())
    index_lines = max(
        (len(read_text(Path(md) / "MEMORY.md").splitlines()) for md in project_mem_dirs),
        default=0,
    )

    return {
        "present": present,
        "skills": skills,
        "commands": commands,
        "agents": agents,
        "plugins": plugins_found,
        "mcp": sorted(set(mcp)),
        "plugin_mcp": sorted(set(plugin_mcp)),
        "mcp_blobs": mcp_blobs,
        "settings_files": settings_files,
        "memory_dirs": len(mem_dirs),
        "memory_files": mem_files,
        "global_memory_files": mem_files - project_mem_files,
        "project_memory": project_mem_files > 0,
        "project_memory_index_lines": index_lines,
    }


def collect_codex(home: Path, project: Path) -> dict:
    xdir = home / ".codex"
    present = is_dir(xdir)
    cfg_path = xdir / "config.toml"
    cfg = load_toml(cfg_path) or {}
    cfg_text = read_text(cfg_path) if is_file(cfg_path) else ""

    disabled: set[str] = set()
    sk_cfg = cfg.get("skills") if isinstance(cfg, dict) else None
    if isinstance(sk_cfg, dict):
        for item in sk_cfg.get("config", []) or []:
            if isinstance(item, dict) and item.get("enabled") is False and item.get("path"):
                disabled.add(realpath(Path(str(item["path"]))))

    skills: list[dict] = []

    def add(root: Path, source: str):
        for sk in find_skill_files(root, max_depth=4):
            if realpath(sk) in disabled:
                continue
            skills.append({"name": sk.parent.name, "source": source, "chars": skill_description_chars(sk)})

    add(xdir / "skills", "personal")
    add(home / ".agents" / "skills", "personal")
    if realpath(project) != realpath(home):
        add(project / ".agents" / "skills", "project")
        add(project / ".codex" / "skills", "project")

    plugins_found = 0
    plugins = cfg.get("plugins") if isinstance(cfg, dict) else None
    if isinstance(plugins, dict):
        for key in sorted(plugins):
            val = plugins[key]
            if not (isinstance(val, dict) and val.get("enabled", True)):
                continue
            name, _, market = key.partition("@")
            base = xdir / "plugins" / "cache" / market / name
            if not is_dir(base):
                continue
            try:
                versions = sorted(v for v in os.listdir(base) if not v.startswith("."))
            except OSError:
                versions = []
            if not versions:
                continue
            plugins_found += 1
            add(base / versions[-1] / "skills", f"plugin:{name}")

    mcp = []
    servers = cfg.get("mcp_servers") if isinstance(cfg, dict) else None
    if isinstance(servers, dict):
        for k in sorted(servers):
            v = servers[k]
            if isinstance(v, dict) and v.get("enabled") is False:
                continue
            mcp.append(k)

    budget = None
    if isinstance(sk_cfg, dict) and isinstance(sk_cfg.get("max_context_tokens"), int):
        budget = sk_cfg["max_context_tokens"]
    guard_rules = 0
    rdir = xdir / "rules"
    if is_dir(rdir):
        try:
            for k in sorted(os.listdir(rdir)):
                if k.endswith(".rules"):
                    guard_rules += len(re.findall(r'decision\s*=\s*"(forbidden|prompt)"', read_text(rdir / k)))
        except OSError:
            pass

    mem_dir = xdir / "memories"
    mem_files = count_md(mem_dir)

    return {
        "present": present,
        "config_found": bool(cfg),
        "skill_budget_tokens": budget,
        "guard_rules": guard_rules,
        "config_text": cfg_text,
        "sandbox_mode": cfg.get("sandbox_mode") if isinstance(cfg, dict) else None,
        "approval_policy": cfg.get("approval_policy") if isinstance(cfg, dict) else None,
        "skills": skills,
        "plugins": plugins_found,
        "mcp": mcp,
        "memory_files": mem_files,
    }


# ---------------------------------------------------------------- project

CODE_MARKERS = ["package.json", "pyproject.toml", "requirements.txt", "setup.py", "Cargo.toml", "go.mod",
                "Gemfile", "pom.xml", "build.gradle", "build.gradle.kts", "composer.json", "Package.swift",
                "deno.json", "mix.exs", "Makefile", "CMakeLists.txt"]
SKIP_DIRS = {"node_modules", ".git", ".venv", "venv", "dist", "build", "__pycache__", ".next", "target", "vendor", "Pods"}
TEST_DIR_NAMES = {"test", "tests", "__tests__", "spec", "specs", "e2e"}
TEST_FILE_RX = re.compile(r"(^test_.*\.py$|.*_test\.(py|go|rb|exs)$|.*\.(test|spec)\.[jt]sx?$|.*Tests?\.swift$)")
SOURCE_EXTENSIONS = {".py", ".js", ".jsx", ".ts", ".tsx", ".go", ".rb", ".rs", ".swift", ".java", ".kt", ".cs", ".exs", ".php"}


def collect_project(project: Path, home: Path) -> dict:
    same_as_home = realpath(project) == realpath(home)
    out = {"same_as_home": same_as_home}

    def exists_any(names):
        return any(is_file(project / n) or is_dir(project / n) for n in names)

    out["readme"] = exists_any(["README.md", "README", "README.txt", "readme.md", "README.rst"])
    out["agent_docs"] = exists_any(["docs", "doc", ".agent", "ARCHITECTURE.md", "CONTRIBUTING.md", ".github/copilot-instructions.md"])
    out["git"] = is_dir(project / ".git") or is_file(project / ".git")
    out["gitignore"] = is_file(project / ".gitignore")
    out["ci"] = is_dir(project / ".github" / "workflows") or is_file(project / ".gitlab-ci.yml") or is_dir(project / ".circleci")
    code = exists_any(CODE_MARKERS) or any(
        str(k).endswith((".xcodeproj", ".sln", ".csproj")) for k in (os.listdir(project) if is_dir(project) else []))
    out["code_project"] = bool(code)

    tests = False
    source_files = 0
    if is_dir(project) and not same_as_home:
        budget = 6000
        stack = [(project, 0, False)]
        while stack and budget > 0 and not tests:
            d, depth, in_test_dir = stack.pop()
            try:
                kids = sorted(os.listdir(d))
            except OSError:
                continue
            for k in kids:
                if budget <= 0:
                    break
                budget -= 1
                if k in SKIP_DIRS or k.startswith("."):
                    continue
                p = d / k
                if is_dir(p):
                    test_dir = k.lower() in TEST_DIR_NAMES
                    if depth < 3 or (depth == 3 and test_dir):
                        stack.append((p, depth + 1, in_test_dir or test_dir))
                elif is_file(p):
                    is_source = p.suffix in SOURCE_EXTENSIONS
                    if TEST_FILE_RX.match(k) or (in_test_dir and is_source):
                        tests = True
                        break
                    if is_source:
                        source_files += 1
    out["tests"] = tests
    if tests or source_files >= 5:
        out["code_project"] = True

    env_exposed = False
    if out["git"] and is_file(project / ".env"):
        gi = read_text(project / ".gitignore") if out["gitignore"] else ""
        env_exposed = not re.search(r"(?m)^\s*\.env(\*|\.\*)?\s*$|^\s*\*\.env\s*$|^\s*\.env\*", gi)
    out["env_not_ignored"] = env_exposed
    return out


# ---------------------------------------------------------------- scoring

class Findings:
    def __init__(self):
        self.items: list[dict] = []

    def add(self, cat: str, fid: str, points: float, fact: str, fix: str | None = None, good: bool = False):
        self.items.append({"category": cat, "id": fid, "points": round(points, 1), "fact": fact, "fix": fix, "good": good})

    def for_cat(self, cat: str):
        return [f for f in self.items if f["category"] == cat]


def score_rules(rules: list[dict], hosts: list[str], analyses: dict, f: Findings) -> float:
    if not rules:
        f.add("rules", "no-rules", 100, "No rules files found (no CLAUDE.md or AGENTS.md).",
              "Write a short rules file for your AI: what this project is, how to run and test it, and what it must never do.")
        return 0.0

    coverage = 0.0
    per_host = 20.0 / max(1, len(hosts))
    for h in hosts:
        if any(r["scope"] == "global" and h in r["hosts"] for r in rules):
            coverage += per_host
        else:
            name = "~/.claude/CLAUDE.md" if h == "claude" else "~/.codex/AGENTS.md"
            tool = "Claude Code" if h == "claude" else "Codex"
            f.add("rules", f"no-global-{h}", per_host, f"No global rules file for {tool}.",
                  f"Add a short global file at {name} with how you like to work (tone, testing, what needs your OK).")
    proj = [r for r in rules if r["scope"] in ("project", "parent")]
    if proj:
        coverage += 20
        missing = [h for h in hosts if not any(h in r["hosts"] for r in proj)]
        if missing and len(hosts) > 1:
            tool = "Codex" if missing[0] == "codex" else "Claude Code"
            fname = "AGENTS.md" if missing[0] == "codex" else "CLAUDE.md"
            coverage -= 5
            f.add("rules", "one-tool-only", 5, f"This project has rules for one tool only. {tool} will not see them.",
                  f"Add a {fname} in the project, or make it a link to the file you already have, so both tools read the same rules.")
    else:
        f.add("rules", "no-project-rules", 20, "This project has no rules file.",
              "Add a CLAUDE.md or AGENTS.md to the project with how to build, test and check work here.")

    quality = 60.0
    total_bytes = 0
    pen_dup = pen_size = pen_struct = 0.0
    for r in rules:
        a = analyses[r["real"]]
        total_bytes += a["bytes"]
        if a["bytes"] < 200:
            pen_size += 10
            f.add("rules", f"tiny:{r['label']}", 10, f"{r['label']} is almost empty ({a['words']} words).",
                  f"Fill in {r['label']} with the few facts your AI keeps getting wrong.")
        elif a["bytes"] > 20000:
            pen_size += 15
            f.add("rules", f"bloated:{r['label']}", 15, f"{r['label']} is very long (about {a['tokens']:,} tokens). Long files get skimmed and cost money on every message.",
                  f"Cut {r['label']} down to the rules that change what the AI does. Move rare how-to steps into separate skills or docs.")
        if a["bytes"] > 1000 and a["headings"] == 0:
            pen_struct += 3
            f.add("rules", f"noheadings:{r['label']}", 3, f"{r['label']} has no section headings.",
                  f"Add a few headings to {r['label']} so rules are easy to find and update.")
        if a["dup_lines"]:
            pen_dup += 2 * a["dup_lines"]
    pen_dup = min(15.0, pen_dup)
    dup_total = sum(analyses[r["real"]]["dup_lines"] for r in rules)
    if dup_total:
        f.add("rules", "dup-lines", pen_dup, f"{dup_total} repeated line(s) inside rules files.",
              "Delete the repeated lines. Saying a rule twice does not make it stronger; it makes the file harder to keep right.")
    quality -= min(25.0, pen_size) + pen_dup + min(9.0, pen_struct)

    if total_bytes > 40000:
        quality -= 10
        f.add("rules", "total-bloat", 10, f"All rules files together are about {est_tokens(total_bytes):,} tokens, loaded before you type anything.",
              "Trim your rules files so they add up to well under 10,000 tokens.")

    # Lines repeated across different files.
    owners: dict[str, set] = {}
    for r in rules:
        for n in analyses[r["real"]]["_normalized"]:
            owners.setdefault(n, set()).add(r["real"])
    cross = sum(1 for v in owners.values() if len(v) > 1)
    if cross:
        p = min(10.0, float(cross))
        quality -= p
        f.add("rules", "cross-dup", p, f"{cross} line(s) appear in more than one rules file.",
              "Keep each rule in one place: shared habits in the global file, project facts in the project file.")

    words = sum(analyses[r["real"]]["words"] for r in rules)
    filler = sum(analyses[r["real"]]["filler"] for r in rules)
    density = (filler * 1000.0 / words) if words else 0.0
    if density > 10:
        quality -= 10
        f.add("rules", "filler", 10, f"Lots of vague wording ({filler} phrases like \"best practices\" or \"be careful\").",
              "Swap vague lines for exact ones. Instead of \"write good tests\", say which command to run and what must pass.")
    elif density > 5:
        quality -= 5
        f.add("rules", "filler", 5, f"Some vague wording ({filler} phrases like \"best practices\" or \"be careful\").",
              "Swap vague lines for exact ones the AI can check.")

    stale = sum(analyses[r["real"]]["stale_dates"] for r in rules)
    if stale:
        p = min(8.0, 2.0 * stale)
        quality -= p
        f.add("rules", "stale", p, f"{stale} date(s) in rules files are more than a year old.",
              "Re-read the rules that mention old dates. Remove anything that is no longer true.")

    always = set().union(*(analyses[r["real"]]["_always"] for r in rules))
    never = set().union(*(analyses[r["real"]]["_never"] for r in rules))
    clash = sorted(always & never)
    if clash:
        p = min(9.0, 3.0 * len(clash))
        quality -= p
        f.add("rules", "contradictions", p, f"{len(clash)} possible contradiction(s): the same action is both required and forbidden.",
              "Search your rules for lines that say \"always\" and \"never\" about the same thing, and keep one.")

    if quality >= 55 and coverage >= 35:
        f.add("rules", "rules-ok", 0, "Rules files are in place and mostly tidy.", good=True)
    return max(0.0, min(100.0, coverage + max(0.0, quality)))


def claude_skill_budget(claude: dict):
    """Reads Claude Code's skill-listing limits if the user set them."""
    max_desc = frac = None
    for _, _, data in claude["settings_files"]:
        if isinstance(data.get("skillListingMaxDescChars"), (int, float)):
            max_desc = int(data["skillListingMaxDescChars"])
        if isinstance(data.get("skillListingBudgetFraction"), (int, float)):
            frac = float(data["skillListingBudgetFraction"])
    return max_desc, frac


ASSUMED_WINDOW = 200_000  # tokens; used only to turn a budget fraction into tokens


def score_context(claude: dict, codex: dict, hosts: list[str], rules_tokens: dict, f: Findings) -> tuple[float, dict]:
    stats = {}
    load_pen = count_pen = dup_pen = mcp_pen = 0.0
    for h, data in (("claude", claude), ("codex", codex)):
        if h not in hosts:
            continue
        tool = "Claude Code" if h == "claude" else "Codex"
        n_sk = len(data["skills"])
        n_mcp = len(data["mcp"]) + len(data.get("plugin_mcp", []))
        names: dict[str, int] = {}
        for sk in data["skills"]:
            names[sk["name"]] = names.get(sk["name"], 0) + 1
        dups = sorted(n for n, c in names.items() if c > 1)

        cap_note = None
        if h == "claude":
            max_desc, frac = claude_skill_budget(claude)
            chars = sum(min(sk["chars"], (max_desc + 30) if max_desc else sk["chars"]) for sk in data["skills"])
            desc_tokens = est_tokens(chars)
            if frac:
                cap = int(frac * ASSUMED_WINDOW)
                if desc_tokens > cap:
                    desc_tokens = cap
                cap_note = f"skill list capped by your setting (about {cap:,} tokens, assuming a 200,000-token window)"
            elif max_desc:
                cap_note = f"skill summaries cut to {max_desc} characters by your setting"
        else:
            desc_tokens = est_tokens(sum(sk["chars"] for sk in data["skills"]))
            cap = data.get("skill_budget_tokens")
            if cap and desc_tokens > cap:
                desc_tokens = cap
            if cap:
                cap_note = f"skill list capped at {cap:,} tokens by your config"
        load = rules_tokens.get(h, 0) + desc_tokens + 500 * n_mcp
        stats[h] = {"skills": n_sk, "mcp": n_mcp, "dup_skills": len(dups), "load_tokens": load,
                    "plugins": data["plugins"], "skill_tokens": desc_tokens, "cap_note": cap_note}

        # One point per 1,000 tokens over 15,000, up to 55.
        lp = round(min(55.0, max(0.0, (load - 15000) / 1000.0)), 1)
        if lp:
            load_pen = max(load_pen, lp)
            f.add("context", f"load-{h}", lp, f"{tool} loads roughly {load:,} tokens of rules, skill summaries and tool lists before you type.",
                  f"Cut what {tool} loads every time: shorter rules, fewer always-on skills and tool servers. Aim for under 15,000 tokens.")
        cp = 5.0 if n_sk > 250 else 0.0
        if cp:
            count_pen = max(count_pen, cp)
            f.add("context", f"skills-{h}", cp, f"{tool} has {n_sk} skills turned on. With this many, the AI is more likely to pick the wrong one.",
                  f"Turn off {tool} skills and plugins you have not used in the last month.")
        if n_mcp > 12:
            p = min(10.0, 2.0 * (n_mcp - 12))
            mcp_pen = max(mcp_pen, p)
            f.add("context", f"mcp-{h}", p, f"{tool} has {n_mcp} MCP tool servers connected.",
                  f"Turn on rarely used {tool} MCP servers only in the projects that need them.")
        if dups:
            p = min(5.0, 0.5 * len(dups))
            dup_pen = max(dup_pen, p)
            f.add("context", f"dup-skills-{h}", p, f"{tool} has {len(dups)} skill name(s) installed more than once.",
                  "Remove the extra copies so the AI is not choosing between two versions of the same skill.")
    score = 100.0 - load_pen - count_pen - dup_pen - mcp_pen
    if score >= 90:
        f.add("context", "context-ok", 0, "Startup load is light.", good=True)
    return max(0.0, score), stats


def score_memory(claude: dict, codex: dict, project: dict, hosts: list[str], f: Findings) -> float:
    global_mem = claude["global_memory_files"] > 0 or codex["memory_files"] > 0
    proj_mem = claude["project_memory"] or project["agent_docs"]
    if not global_mem and not proj_mem:
        f.add("memory", "no-memory", 80, "No memory or notes system found. Your AI starts from zero every session.",
              "Turn on memory (Claude Code auto memory or Codex memories), or keep a short notes file the AI updates as it learns.")
        return 20.0
    score = 60.0 if global_mem and not proj_mem else (75.0 if proj_mem and not global_mem else 100.0)
    if not proj_mem:
        f.add("memory", "no-project-memory", 25, "Memory is on, but nothing is saved for this project.",
              "Give this project a docs or notes folder the AI can read, so lessons stick to the project.")
    if not global_mem:
        f.add("memory", "no-global-memory", 20, "No saved memory across projects.",
              "Turn on memory so the AI keeps facts about you between projects.")
    if claude["project_memory_index_lines"] > 200:
        score -= 15
        f.add("memory", "memory-index-long", 15, f"The memory index for this project is {claude['project_memory_index_lines']} lines. Only the first 200 lines load.",
              "Shorten the memory index to under 200 lines and move details into topic files.")
    if score >= 90:
        f.add("memory", "memory-ok", 0, "Memory is in use.", good=True)
    return score


DANGER_ALLOW = [
    (re.compile(r"rm\s+-[a-z]*r[a-z]*f|rm\s+-[a-z]*f[a-z]*r|^Bash\(rm(:|\s)\*\)$"), "delete any files (rm)"),
    (re.compile(r"\bsudo\b"), "run admin commands (sudo)"),
    (re.compile(r"(curl|wget)[^)]*\|\s*(ba|z)?sh"), "download and run scripts"),
    (re.compile(r"push\s+(--force|-f)\b"), "force-push to git"),
    (re.compile(r"chmod\s+777|mkfs|\bdd\s"), "change disks or open file permissions"),
]


def bash_guard_hooks(settings_files) -> int:
    """Counts PreToolUse hooks that run on shell commands."""
    n = 0
    for _, _, data in settings_files:
        hooks = data.get("hooks")
        if not isinstance(hooks, dict):
            continue
        for entry in hooks.get("PreToolUse") or []:
            if not isinstance(entry, dict):
                continue
            m = str(entry.get("matcher", "") or "")
            if m in ("", "*", ".*") or re.search(r"\bBash\b", m):
                n += len(entry.get("hooks") or [1])
    return n


GUARD_FACTOR = 0.4  # permission penalties keep 40% when a guard is in place


def score_safety(claude: dict, codex: dict, rules: list[dict], project: dict, hosts: list[str], secrets: dict, f: Findings) -> float:
    score = 100.0
    allow: list[str] = []
    deny: list[str] = []
    default_mode = None
    skip_prompt = False
    for label, _, data in claude["settings_files"]:
        perms = data.get("permissions") if isinstance(data.get("permissions"), dict) else {}
        allow += [str(x) for x in perms.get("allow", []) or []]
        deny += [str(x) for x in perms.get("deny", []) or []]
        if perms.get("defaultMode"):
            default_mode = perms.get("defaultMode")
        if data.get("skipDangerousModePermissionPrompt") or data.get("dangerouslySkipPermissions"):
            skip_prompt = True
    guards = bash_guard_hooks(claude["settings_files"])
    k = GUARD_FACTOR if guards else 1.0
    tail = ""
    claude_pen = 0.0

    def pen(fid, pts, fact, fix):
        nonlocal claude_pen
        p = round(pts * k, 1)
        claude_pen += p
        f.add("safety", fid, p, fact + tail, fix)

    if default_mode == "bypassPermissions":
        pen("bypass", 25, "Claude Code is set to skip all permission checks (bypass mode).",
            "Switch Claude Code's default mode from bypass to normal or accept-edits, and allow only the commands you trust.")
    if skip_prompt:
        pen("skip-prompt", 5, "The warning before entering bypass mode is turned off.", "Turn the bypass-mode warning back on.")
    bare_bash = any(a.strip() in ("Bash", "Bash(*)", "Bash(:*)", "Bash(**)") for a in allow)
    if bare_bash:
        pen("bash-all", 15, "Claude Code may run any shell command without asking.",
            "Replace the blanket shell permission with a short list of safe commands (tests, builds, git status).")
    hits = []
    for a in allow:
        for rx, what in DANGER_ALLOW:
            if rx.search(a) and what not in hits:
                hits.append(what)
    if hits:
        pen("danger-allow", min(20.0, 10.0 * len(hits)), "Claude Code is allowed to " + "; ".join(hits) + " without asking.",
            "Remove allow rules for risky commands. Let the AI ask first for anything that deletes, force-pushes or needs admin rights.")
    if bare_bash and not deny:
        pen("no-deny", 5, "Shell is fully allowed and there are no deny rules as a backstop.",
            "Add deny rules for the commands that should never run (for example dropping a database).")
    score -= claude_pen
    if guards and claude_pen:
        f.add("safety", "guard-hook", 0, f"Claude Code has {guards} safety hook(s) that check shell commands before they run. "
              "That cuts the risk of the wide permissions above, so they count for less than half.", good=True)
    elif guards:
        f.add("safety", "guard-hook", 0, "Claude Code has a safety hook that checks shell commands before they run.", good=True)

    # Codex sandbox
    if "codex" in hosts:
        sm, ap = codex.get("sandbox_mode"), codex.get("approval_policy")
        ck = GUARD_FACTOR if codex.get("guard_rules") else 1.0
        ctail = " Codex rules block or ask about some commands, so this counts for less." if ck < 1 else ""
        if sm == "danger-full-access":
            score -= 20 * ck
            f.add("safety", "codex-sandbox", round(20 * ck, 1), "Codex runs with the sandbox off (full access to your computer)." + ctail,
                  "Set Codex sandbox_mode to workspace-write so it can only change files in your project.")
            if ap == "never":
                score -= 10 * ck
                f.add("safety", "codex-never-ask", round(10 * ck, 1), "Codex never asks before acting, and the sandbox is off." + ctail,
                      "Set Codex approval_policy to on-request so it asks before risky steps, or add Codex rules that block dangerous commands.")

    # Secrets
    rules_hits = secrets.get("rules", {})
    cfg_hits = secrets.get("config", {})
    if rules_hits:
        n = sum(sum(v.values()) for v in rules_hits.values())
        score -= 40
        f.add("safety", "secret-in-rules", 40, f"{n} secret-looking value(s) found in rules files: " + ", ".join(sorted(rules_hits)) + ". The AI reads these files every session.",
              "Move keys and passwords out of rules files into a password manager or environment variables, then change those keys.")
    if cfg_hits:
        n = sum(sum(v.values()) for v in cfg_hits.values())
        score -= 15
        f.add("safety", "secret-in-config", 15, f"{n} secret-looking value(s) saved in plain text in tool settings: " + ", ".join(sorted(cfg_hits)) + ".",
              "Load these keys from environment variables or a password manager instead of pasting them into config files.")
    if project.get("env_not_ignored"):
        score -= 10
        f.add("safety", "env-not-ignored", 10, "This project has a .env file that git is not told to ignore.",
              "Add .env to .gitignore so secrets do not get committed.")
    if score >= 90:
        f.add("safety", "safety-ok", 0, "No risky permission settings or exposed secrets found.", good=True)
    return max(0.0, min(100.0, score))


def score_structure(project: dict, has_project_rules: bool, f: Findings):
    """Returns None (not graded) when the folder is not a project."""
    if project["same_as_home"]:
        f.add("structure", "not-graded", 0, "Not graded: the report was run from your home folder, not a project. "
              "Run it inside a project to grade README, docs, git and tests.", good=True)
        return None
    if not project["code_project"] and not project["git"]:
        f.add("structure", "not-graded", 0, "Not graded: this folder has no code and no git, so it looks like a parent or "
              "notes folder rather than a project. Run the report inside a code project to grade it.", good=True)
        return None
    parts = [("readme", 25), ("agent_docs", 20), ("git", 15), ("gitignore", 5)]
    if project["code_project"]:
        parts += [("tests", 25), ("ci", 10)]
    total = sum(w for _, w in parts)
    got = 0
    msgs = {
        "readme": ("No README.", "Add a README that says what the project is and how to run it. Your AI reads it too."),
        "agent_docs": ("No docs folder or guide for the AI.", "Add a docs/ folder with how the project fits together, so the AI does not guess."),
        "git": ("Not a git repository.", "Put the project in git so you can undo AI changes safely."),
        "gitignore": ("No .gitignore file.", "Add a .gitignore so build files and secrets stay out of git."),
        "tests": ("No tests found.", "Add even a few tests. Tests are how your AI checks its own work."),
        "ci": ("No automatic checks (CI).", "Add a simple CI check that runs your tests on every change."),
    }
    for key, w in parts:
        if project.get(key):
            got += w
        else:
            fact, fix = msgs[key]
            f.add("structure", f"missing-{key}", w * 100.0 / total, fact, fix)
    if not project["code_project"]:
        f.add("structure", "not-code", 0, "No code found here, so tests and CI were not graded.", good=True)
    if got == total:
        f.add("structure", "structure-ok", 0, "README, docs, git and tests are all in place.", good=True)
    return got * 100.0 / total


# ---------------------------------------------------------------- main scan

def top_three(fixes: list) -> list:
    """Best three fixes, counting the same fix for two tools only once."""
    out, seen = [], set()
    for x in fixes:
        family = re.sub(r"-(claude|codex)$", "", x["id"])
        if family in seen:
            continue
        seen.add(family)
        out.append({"category": x["category"], "fix": x["fix"], "why": x["fact"]})
        if len(out) == 3:
            break
    return out


def scan(home: Path, project: Path, today: dt.date, adjust: int = 0, notes: list[str] | None = None) -> dict:
    pretty = Pretty(home)
    claude = collect_claude(home, project, pretty)
    codex = collect_codex(home, project)
    hosts = [h for h, d in (("claude", claude), ("codex", codex)) if d["present"]]
    hosts_assumed = False
    if not hosts:
        hosts = ["claude", "codex"]
        hosts_assumed = True

    rules = find_rules_files(home, project)
    analyses = {r["real"]: analyze_rules_text(read_text(r["path"]), today) for r in rules}
    rules_tokens = {"claude": 0, "codex": 0}
    for r in rules:
        for h in r["hosts"]:
            rules_tokens[h] += analyses[r["real"]]["tokens"]

    secrets = {"rules": {}, "config": {}}
    for r in rules:
        c = count_secrets(read_text(r["path"]))
        if c:
            secrets["rules"][r["label"]] = c
    for label, _, data in claude["settings_files"]:
        c = count_secrets(json.dumps(data))
        if c:
            secrets["config"][f"Claude {label}"] = c
    for label, blob in claude["mcp_blobs"]:
        c = count_secrets(json.dumps(blob))
        if c:
            secrets["config"][label] = c
    if codex["config_text"]:
        c = count_secrets(codex["config_text"])
        if c:
            secrets["config"]["Codex config.toml"] = c

    project_info = collect_project(project, home)
    findings = Findings()
    scores = {
        "rules": score_rules(rules, hosts, analyses, findings),
    }
    ctx_score, ctx_stats = score_context(claude, codex, hosts, rules_tokens, findings)
    scores["context"] = ctx_score
    scores["memory"] = score_memory(claude, codex, project_info, hosts, findings)
    scores["safety"] = score_safety(claude, codex, rules, project_info, hosts, secrets, findings)
    has_proj_rules = any(r["scope"] in ("project", "parent") for r in rules)
    scores["structure"] = score_structure(project_info, has_proj_rules, findings)

    graded = [k for k in WEIGHTS if scores[k] is not None]
    weighted = sum(scores[k] * WEIGHTS[k] for k in graded) / sum(WEIGHTS[k] for k in graded)
    base_letter = letter_for(weighted)
    caps = []
    cap_letter = "A"
    if not rules:
        cap_letter = worse_of(cap_letter, "D")
        caps.append("No rules files, so the best possible grade is D.")
    if secrets["rules"]:
        cap_letter = worse_of(cap_letter, "C")
        caps.append("A secret was found in a rules file, so the best possible grade is C.")
    adjust = max(-1, min(1, int(adjust or 0)))
    letter = shift_letter(base_letter, adjust)
    letter = worse_of(letter, cap_letter)

    fixes = sorted((x for x in findings.items if x["fix"] and not x["good"]),
                   key=lambda x: (-x["points"] * WEIGHTS[x["category"]], list(WEIGHTS).index(x["category"]), x["id"]))

    total_skills = sum(len(d["skills"]) for h, d in (("claude", claude), ("codex", codex)) if h in hosts)
    total_mcp = sum(ctx_stats[h]["mcp"] for h in ctx_stats)
    secret_count = sum(sum(v.values()) for grp in secrets.values() for v in grp.values())
    safety_flags = len([x for x in findings.for_cat("safety") if not x["good"]])

    clean_notes = []
    for n in (notes or [])[:3]:
        n = re.sub(r"\s+", " ", str(n)).strip()[:240]
        if n and not any(sum(c.values()) for c in [count_secrets(n)]):
            clean_notes.append(n)

    return {
        "version": VERSION,
        "date": today.isoformat(),
        "hosts": hosts,
        "hosts_assumed": hosts_assumed,
        "overall": {"score": round(weighted, 1), "base_letter": base_letter, "letter": letter,
                    "adjust": adjust, "caps": caps},
        "categories": {k: {"name": CATEGORY_NAMES[k], "graded": scores[k] is not None,
                           "score": None if scores[k] is None else round(scores[k], 1),
                           "letter": "Not graded" if scores[k] is None else letter_for(scores[k]),
                           "weight": WEIGHTS[k]} for k in WEIGHTS},
        "rules_files": [{"label": r["label"], "also": r["labels"][1:], "path": pretty(r["path"]),
                         "tools": sorted(r["hosts"]),
                         **{k: v for k, v in analyses[r["real"]].items() if not k.startswith("_")}} for r in rules],
        "context": ctx_stats,
        "claude": {"present": claude["present"], "skills": len(claude["skills"]), "commands": claude["commands"],
                   "agents": claude["agents"], "plugins": claude["plugins"], "mcp": len(claude["mcp"]) + len(claude["plugin_mcp"]),
                   "memory_files": claude["memory_files"], "project_memory": claude["project_memory"]},
        "codex": {"present": codex["present"], "skills": len(codex["skills"]), "plugins": codex["plugins"],
                  "mcp": len(codex["mcp"]), "memory_files": codex["memory_files"],
                  "sandbox_mode": codex["sandbox_mode"], "approval_policy": codex["approval_policy"]},
        "project": {k: v for k, v in project_info.items()},
        "project_path": pretty(project),
        "secrets": {grp: {label: sum(c.values()) for label, c in v.items()} for grp, v in secrets.items()},
        "findings": findings.items,
        "top_fixes": top_three(fixes),
        "notes": clean_notes,
        "share": {
            "overall": letter,
            "grades": {CATEGORY_NAMES[k]: ("Not graded" if scores[k] is None else letter_for(scores[k])) for k in WEIGHTS},
            "counts": {
                "Rules files found": len(rules),
                "Words in rules files": sum(a["words"] for a in analyses.values()),
                "Skills turned on": total_skills,
                "MCP servers": total_mcp,
                "Secrets found in plain text": secret_count,
                "Safety flags": safety_flags,
            },
        },
    }


# ---------------------------------------------------------------- output

def load_config() -> dict:
    cfg = load_json(SKILL_DIR / "config.json") or {}
    return {
        "setup_day_url": cfg.get("setup_day_url") or "https://withmana.ai",
        "bootcamp_url": cfg.get("bootcamp_url") or cfg.get("setup_day_url") or "https://withmana.ai",
    }


GRADE_CLASS = {"A": "g-a", "B": "g-b", "C": "g-c", "D": "g-d", "F": "g-f", "Not graded": "g-n"}
MONTH_ABBR = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]

REPORT_CSS = """
:root {
  color-scheme: light;
  --bg: #f5f2ee; --paper: #fffdfa; --ink: #1a1714; --muted: #5a5552; --faint: #8c8580;
  --line: #e6dfd5; --line-soft: #efe9e1; --track: #ece6dd; --teal: #1e4d47; --teal-ink: #ffffff;
  --g-a: #1f6b4e; --g-b: #4d7424; --g-c: #a36a00; --g-d: #c04f17; --g-f: #b3261e; --g-n: #8c8580;
  --serif: "Iowan Old Style", "Source Serif 4", "Source Serif Pro", Charter, "Bitstream Charter", Georgia, serif;
  --sans: "Inter Tight", Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  --mono: ui-monospace, "SF Mono", SFMono-Regular, Menlo, Consolas, monospace;
}
* { box-sizing: border-box; }
html { -webkit-text-size-adjust: 100%; }
body { margin: 0; background: var(--bg); color: var(--ink); font: 16px/1.55 var(--sans); -webkit-font-smoothing: antialiased; }
li, p, td, h1, h3 { overflow-wrap: anywhere; }
a { color: inherit; }
.g-a { --g: var(--g-a); } .g-b { --g: var(--g-b); } .g-c { --g: var(--g-c); }
.g-d { --g: var(--g-d); } .g-f { --g: var(--g-f); } .g-n { --g: var(--g-n); }
main { max-width: 920px; margin: 0 auto; padding: 28px 20px 56px; }

.topbar { display: flex; align-items: center; justify-content: space-between; gap: 12px; font-size: 13px; color: var(--muted); margin-bottom: 18px; }
.brand { display: inline-flex; align-items: center; gap: 9px; font-weight: 650; color: var(--ink); letter-spacing: -0.005em; }
.brand svg { width: 22px; height: 22px; border-radius: 6px; flex: none; }
.topbar .by a { text-decoration: none; border-bottom: 1px solid var(--line); }

.sheet { background: var(--paper); border: 1px solid var(--line); border-radius: 18px; box-shadow: 0 1px 0 rgba(26,23,20,.03), 0 12px 32px -18px rgba(26,23,20,.18); }
.hero { position: relative; overflow: hidden; display: grid; grid-template-columns: auto 1fr; gap: 28px; align-items: center; padding: 34px 36px 28px; }
.hero::before { content: ""; position: absolute; inset: 0 0 auto 0; height: 4px; background: var(--g); }
.mark { position: relative; width: 168px; height: 168px; flex: none; }
.mark svg { width: 100%; height: 100%; transform: rotate(-90deg); }
.mark .ring-track { stroke: var(--track); }
.mark .ring-fill { stroke: var(--g); }
.mark .letter { position: absolute; inset: 0; display: grid; place-items: center; font: 600 96px/1 var(--serif); color: var(--g); letter-spacing: -0.04em; padding-bottom: 6px; }
.eyebrow { margin: 0 0 6px; font-size: 12px; font-weight: 650; letter-spacing: .09em; text-transform: uppercase; color: var(--faint); }
h1 { font: 600 clamp(28px, 4.2vw, 40px)/1.08 var(--serif); letter-spacing: -0.02em; margin: 0 0 10px; text-wrap: balance; }
h1 em { font-style: normal; color: var(--g); }
.meta { display: flex; flex-wrap: wrap; gap: 4px 10px; font-size: 14px; color: var(--muted); margin: 0; padding: 0; list-style: none; }
.meta li + li::before { content: ""; display: inline-block; width: 3px; height: 3px; border-radius: 50%; background: var(--faint); vertical-align: middle; margin: -2px 10px 0 0; }
.meta b { color: var(--ink); font-weight: 650; font-variant-numeric: tabular-nums; }
.trust { display: inline-flex; align-items: center; gap: 8px; margin-top: 16px; padding: 7px 12px 7px 10px; border-radius: 999px; font-size: 13.5px; font-weight: 550; color: var(--teal); background: color-mix(in srgb, var(--teal) 9%, transparent); border: 1px solid color-mix(in srgb, var(--teal) 22%, transparent); }
.trust svg { width: 15px; height: 15px; flex: none; }
.caps { margin: 12px 0 0; padding: 0; list-style: none; font-size: 14px; color: var(--muted); }
.caps li { padding-left: 14px; position: relative; }
.caps li::before { content: ""; position: absolute; left: 0; top: .62em; width: 6px; height: 6px; border-radius: 50%; background: var(--g-d); }

.subjects { grid-column: 1 / -1; display: grid; grid-template-columns: repeat(5, 1fr); margin: 6px 0 0; padding: 0; list-style: none; border-top: 1px solid var(--line); }
.subjects li { padding: 14px 10px 0; display: flex; flex-direction: column; gap: 2px; min-width: 0; }
.subjects li + li { border-left: 1px solid var(--line-soft); }
.subjects span { font-size: 12.5px; color: var(--muted); line-height: 1.25; }
.subjects b { font: 600 30px/1.1 var(--serif); color: var(--g); }
.subjects .g-n b { font: 600 13px/2.6 var(--sans); }

section { margin-top: 40px; }
h2 { display: flex; flex-wrap: wrap; align-items: baseline; gap: 2px 10px; font: 600 24px/1.2 var(--serif); letter-spacing: -0.01em; margin: 0 0 14px; }
h2 small { font: 500 13px/1 var(--sans); color: var(--faint); letter-spacing: 0; }
.muted { color: var(--muted); font-size: 14px; }

.fixes { list-style: none; margin: 0; padding: 0; counter-reset: fix; }
.fixes li { counter-increment: fix; display: grid; grid-template-columns: 44px 1fr; gap: 4px 14px; padding: 18px 22px 18px 18px; }
.fixes li + li { border-top: 1px solid var(--line-soft); }
.fixes li::before { content: counter(fix); grid-row: 1 / span 2; width: 34px; height: 34px; border-radius: 50%; display: grid; place-items: center; font: 600 17px/1 var(--serif); background: var(--ink); color: var(--paper); margin-top: 1px; }
.fix-title { font-weight: 650; font-size: 16.5px; line-height: 1.4; }
.fix-why { font-size: 14px; color: var(--muted); }
.tag { display: inline-block; font-size: 11.5px; font-weight: 650; letter-spacing: .04em; text-transform: uppercase; color: var(--faint); margin-right: 8px; }
.fixes .empty { display: block; padding: 20px 22px; color: var(--muted); }
.fixes .empty::before { display: none; }

.areas { list-style: none; margin: 0; padding: 0; }
.area { display: grid; grid-template-columns: 210px 1fr; gap: 6px 28px; padding: 22px 24px; }
.area + .area { border-top: 1px solid var(--line-soft); }
.area-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 10px; }
.area h3 { margin: 0; font-size: 16.5px; font-weight: 650; line-height: 1.3; }
.area .weight { font-size: 13px; color: var(--faint); }
.chip { flex: none; min-width: 46px; height: 46px; padding: 0 8px; border-radius: 12px; display: grid; place-items: center; font: 600 26px/1 var(--serif); color: var(--g); background: color-mix(in srgb, var(--g) 11%, transparent); border: 1px solid color-mix(in srgb, var(--g) 26%, transparent); }
.g-n .chip { font: 600 12px/1.15 var(--sans); text-align: center; width: 64px; }
.bar { display: flex; align-items: center; gap: 12px; margin: 4px 0 12px; }
.track { position: relative; flex: 1; height: 8px; border-radius: 99px; background: var(--track); overflow: hidden; }
.fill { position: absolute; inset: 0 auto 0 0; border-radius: 99px; background: var(--g); }
.track::after { content: ""; position: absolute; inset: 0; background: linear-gradient(90deg, transparent calc(60% - 1px), var(--paper) calc(60% - 1px), var(--paper) 60%, transparent 60%, transparent calc(70% - 1px), var(--paper) calc(70% - 1px), var(--paper) 70%, transparent 70%, transparent calc(80% - 1px), var(--paper) calc(80% - 1px), var(--paper) 80%, transparent 80%, transparent calc(90% - 1px), var(--paper) calc(90% - 1px), var(--paper) 90%, transparent 90%); opacity: .9; }
.score { font: 600 15px/1 var(--sans); font-variant-numeric: tabular-nums; min-width: 64px; text-align: right; }
.score small { color: var(--faint); font-weight: 500; }
.finds { list-style: none; margin: 0; padding: 0; font-size: 14.5px; }
.finds li { position: relative; padding: 3px 0 3px 26px; }
.finds li::before { content: ""; position: absolute; left: 2px; top: .62em; width: 14px; height: 14px; border-radius: 50%; }
.finds li.bad::before { background: color-mix(in srgb, var(--g-d) 16%, transparent); box-shadow: inset 0 0 0 1px color-mix(in srgb, var(--g-d) 40%, transparent); }
.finds li.bad::after { content: ""; position: absolute; left: 6px; top: calc(.62em + 6px); width: 6px; height: 2px; border-radius: 1px; background: var(--g-d); }
.finds li.ok { color: var(--muted); }
.finds li.ok::before { background: color-mix(in srgb, var(--g-a) 15%, transparent); box-shadow: inset 0 0 0 1px color-mix(in srgb, var(--g-a) 38%, transparent); }
.finds li.ok::after { content: ""; position: absolute; left: 6.5px; top: calc(.62em + 3.5px); width: 3px; height: 6px; border: solid var(--g-a); border-width: 0 2px 2px 0; transform: rotate(45deg); }
.area .aside { margin: 10px 0 0; font-size: 13px; color: var(--faint); }

.notes { list-style: none; margin: 12px 0 0; padding: 0; }
.notes li { padding: 14px 18px; border-left: 3px solid var(--teal); background: color-mix(in srgb, var(--teal) 6%, transparent); border-radius: 0 10px 10px 0; font-size: 15px; }
.notes li + li { margin-top: 8px; }

.panel { padding: 6px 4px; }
.scroll { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; font-size: 14px; font-variant-numeric: tabular-nums; }
th, td { text-align: left; padding: 11px 18px; border-bottom: 1px solid var(--line-soft); vertical-align: top; }
th { font-size: 12px; font-weight: 650; letter-spacing: .05em; text-transform: uppercase; color: var(--faint); }
td.n, th.n { text-align: right; }
tr:last-child td { border-bottom: 0; }
.tables { display: grid; grid-template-columns: minmax(0, 1fr); gap: 14px; }
.scroll table { min-width: 560px; }
td:first-child { min-width: 170px; }
code { font: 12.5px/1.5 var(--mono); word-break: break-all; }
details { margin-top: 12px; font-size: 14px; color: var(--muted); }
summary { cursor: pointer; font-weight: 600; color: var(--ink); }
details ul { padding-left: 18px; }
.est { margin: 12px 0 0; padding-left: 18px; font-size: 13px; color: var(--faint); }

.share-intro { margin: -4px 0 16px; max-width: 62ch; }
.share { display: grid; grid-template-columns: minmax(0, 0.82fr) minmax(0, 1.18fr); min-height: 440px; overflow: hidden;
  background: var(--paper); border: 1px solid var(--line); border-radius: 24px; box-shadow: 0 1px 0 rgba(26,23,20,.03), 0 24px 48px -28px rgba(26,23,20,.35); }
.sc-side { position: relative; display: flex; flex-direction: column; justify-content: space-between; gap: 20px; padding: 30px 30px 26px;
  background: color-mix(in srgb, var(--g) 9%, var(--paper)); border-right: 1px solid color-mix(in srgb, var(--g) 18%, var(--line)); }
.sc-side::before { content: ""; position: absolute; inset: 0 0 auto 0; height: 5px; background: var(--g); }
.sc-head { font: 600 13px/1.3 var(--sans); letter-spacing: .09em; text-transform: uppercase; color: var(--muted); }
.sc-mark { position: relative; width: 190px; height: 190px; align-self: center; }
.sc-mark svg { width: 100%; height: 100%; transform: rotate(-90deg); }
.sc-mark .ring-track { stroke: color-mix(in srgb, var(--g) 16%, var(--paper)); }
.sc-mark .ring-fill { stroke: var(--g); }
.sc-grade { position: absolute; inset: 0; display: grid; place-items: center; padding-bottom: 8px; font: 600 112px/1 var(--serif); color: var(--g); letter-spacing: -0.04em; }
.sc-score { text-align: center; font: 600 15px/1 var(--sans); color: var(--ink); font-variant-numeric: tabular-nums; margin-top: -6px; }
.sc-score::after { content: " / 100"; color: var(--faint); font-weight: 500; }
.sc-brand { display: inline-flex; align-items: center; gap: 8px; font-size: 13px; font-weight: 650; color: var(--ink); }
.sc-brand svg { width: 20px; height: 20px; border-radius: 5px; flex: none; }
.sc-main { display: flex; flex-direction: column; justify-content: center; gap: 30px; padding: 34px 34px; }
.sc-grades { display: grid; grid-template-columns: repeat(5, minmax(0, 1fr)); gap: 8px; }
.sc-g { display: flex; flex-direction: column; justify-content: space-between; gap: 8px; min-height: 124px; padding: 12px 10px 10px; border-radius: 14px;
  background: color-mix(in srgb, var(--g) 8%, var(--paper)); border: 1px solid color-mix(in srgb, var(--g) 22%, transparent); }
.sc-g span { font-size: 12px; line-height: 1.25; color: var(--muted); }
.sc-g b { font: 600 46px/1 var(--serif); color: var(--g); }
.sc-g.g-n b { font: 600 12px/1.2 var(--sans); }
.sc-counts { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 22px 16px; margin: 0; padding: 26px 0 0; border-top: 1px solid var(--line-soft); }
.sc-c { display: flex; flex-direction: column; gap: 4px; min-width: 0; }
.sc-c b { font: 600 32px/1 var(--serif); color: var(--ink); font-variant-numeric: tabular-nums; letter-spacing: -0.01em; }
.sc-c span { font-size: 12.5px; line-height: 1.3; color: var(--muted); }
.sc-c.warn b { color: var(--g-f); }

.cta { margin-top: 40px; display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 14px 24px; padding: 24px 28px; border-radius: 18px; background: #1e4d47; color: #fff; }
.cta p { margin: 0; }
.cta .lead { font: 600 21px/1.25 var(--serif); }
.cta .sub { font-size: 14px; color: rgba(255,255,255,.78); margin-top: 4px; }
.cta .sub a { color: #fff; }
.btn { display: inline-block; padding: 11px 18px; border-radius: 999px; background: #f5f2ee; color: #1a1714; font-weight: 650; font-size: 15px; text-decoration: none; white-space: nowrap; }

footer { margin-top: 32px; padding-top: 20px; border-top: 1px solid var(--line); font-size: 13px; color: var(--faint); }
footer p { margin: 0 0 8px; max-width: 70ch; }

@media (max-width: 720px) {
  main { padding: 16px 12px 40px; }
  .hero { grid-template-columns: minmax(0, 1fr); gap: 18px; padding: 26px 20px 20px; }
  .mark { width: 128px; height: 128px; }
  .mark .letter { font-size: 72px; }
  .subjects { grid-template-columns: repeat(5, minmax(0, 1fr)); }
  .subjects li { padding: 12px 6px 0; }
  .subjects li:first-child { padding-left: 0; }
  .subjects span { font-size: 11px; }
  .subjects b { font-size: 24px; }
  .area { grid-template-columns: minmax(0, 1fr); padding: 18px; }
  .fixes li { grid-template-columns: 34px 1fr; gap: 4px 12px; padding: 16px 18px 16px 14px; }
  .fixes li::before { width: 28px; height: 28px; font-size: 15px; }
  th, td { padding: 10px 12px; }
  .share { grid-template-columns: minmax(0, 1fr); min-height: 0; border-radius: 20px; }
  .sc-side { display: grid; grid-template-columns: auto minmax(0, 1fr); grid-template-areas: "mark head" "mark score" "mark brand"; align-items: center; gap: 4px 18px; padding: 24px 20px 20px; border-right: 0; border-bottom: 1px solid color-mix(in srgb, var(--g) 18%, var(--line)); }
  .sc-head { grid-area: head; align-self: end; }
  .sc-mark { grid-area: mark; width: 112px; height: 112px; }
  .sc-grade { font-size: 64px; padding-bottom: 5px; }
  .sc-score { grid-area: score; text-align: left; margin: 0; font-size: 22px; font-family: var(--serif); }
  .sc-brand { grid-area: brand; align-self: start; margin-top: 6px; }
  .sc-main { padding: 20px; gap: 20px; }
  .sc-grades { gap: 6px; }
  .sc-g { min-height: 84px; padding: 9px 7px 8px; border-radius: 11px; }
  .sc-g span { font-size: 10.5px; }
  .sc-g b { font-size: 28px; }
  .sc-g.g-n b { font-size: 10.5px; }
  .sc-counts { grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 14px; }
  .sc-c b { font-size: 24px; }
  .cta { padding: 22px 20px; }
}
@media print {
  body { background: #fff; font-size: 12.5px; }
  main { max-width: none; padding: 0; }
  .sheet { box-shadow: none; }
  .cta, .share-intro, details { display: none; }
  section, .area, .fixes li, .share { break-inside: avoid; }
  * { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
}
"""

LOGO_SVG = ("<svg viewBox='0 0 64 64' aria-hidden='true'><rect width='64' height='64' rx='14' fill='#1a1714'/>"
            "<path d='M13 46 L24 17 L35 46 M17.5 36 H30.5 M42 31 H56 M49 24 V38' fill='none' stroke='#f5f2ee' "
            "stroke-width='5.5' stroke-linecap='round' stroke-linejoin='round'/></svg>")
LOCK_SVG = ("<svg viewBox='0 0 16 16' aria-hidden='true' fill='none' stroke='currentColor' stroke-width='1.6' "
            "stroke-linecap='round' stroke-linejoin='round'><rect x='3' y='7' width='10' height='7' rx='2'/>"
            "<path d='M5.5 7V5a2.5 2.5 0 0 1 5 0v2'/></svg>")


def _gc(letter: str) -> str:
    return GRADE_CLASS.get(letter, "g-n")


def _nice_date(iso: str) -> str:
    try:
        d = dt.date.fromisoformat(iso)
        return f"{MONTH_ABBR[d.month - 1]} {d.day}, {d.year}"
    except Exception:
        return iso


def share_card_html(share: dict, score: float | None = None) -> str:
    """Grades and counts only: no file, folder or project names."""
    e = html.escape
    gc = _gc(share["overall"])
    grades = "".join(f"<div class='sc-g {_gc(v)}'><span>{e(k)}</span><b>{e(v)}</b></div>"
                     for k, v in share["grades"].items())
    counts = "".join(
        f"<div class='sc-c{' warn' if (k.startswith('Secrets') and int(v)) else ''}'><b>{int(v):,}</b><span>{e(k)}</span></div>"
        for k, v in share["counts"].items())
    ring = ""
    score_line = ""
    if score is not None:
        s = max(0.0, min(100.0, float(score)))
        circ = 326.73
        ring = (f"<circle class='ring-fill' cx='60' cy='60' r='52' fill='none' stroke-width='6' stroke-linecap='round' "
                f"stroke-dasharray='{circ * s / 100:.2f} {circ:.2f}'/>")
        score_line = f"<div class='sc-score'>{s:.0f}</div>"
    return (f"<div class='share {gc}' id='share-card'>"
            f"<div class='sc-side'><div class='sc-head'>My AI setup report card</div>"
            f"<div class='sc-mark'><svg viewBox='0 0 120 120' aria-hidden='true'>"
            f"<circle class='ring-track' cx='60' cy='60' r='52' fill='none' stroke-width='6'/>{ring}</svg>"
            f"<div class='sc-grade'>{e(share['overall'])}</div></div>{score_line}"
            f"<div class='sc-brand'>{LOGO_SVG}Agent Report Card</div></div>"
            f"<div class='sc-main'><div class='sc-grades'>{grades}</div><div class='sc-counts'>{counts}</div></div></div>")


def render_html(r: dict, cfg: dict) -> str:
    e = html.escape
    o = r["overall"]
    cats = r["categories"]
    tools = " and ".join("Claude Code" if h == "claude" else "Codex" for h in r["hosts"])
    if r["hosts_assumed"]:
        tools = "No AI tool settings found"
    letter = o["letter"]
    gcls = _gc(letter)
    article = "an" if letter in ("A", "F") else "a"
    score = max(0.0, min(100.0, float(o["score"])))
    circ = 326.73  # 2 * pi * 52
    dash = f"{circ * score / 100:.2f} {circ:.2f}"

    subjects = "".join(
        f"<li class='{_gc(c['letter'])}'><span>{e(c['name'])}</span><b>{e(c['letter'])}</b></li>"
        for c in cats.values())

    areas = []
    for k, c in cats.items():
        items = [x for x in r["findings"] if x["category"] == k]
        bad = [x for x in items if not x["good"]]
        good = [x for x in items if x["good"]]
        lis = ("".join(f"<li class='bad'>{e(x['fact'])}</li>" for x in bad[:6])
               + "".join(f"<li class='ok'>{e(x['fact'])}</li>" for x in good[:2]))
        cc = _gc(c["letter"])
        if c["graded"]:
            s = max(0.0, min(100.0, float(c["score"])))
            weight = f"Counts for {c['weight']}%"
            meter = (f"<div class='bar'><div class='track' role='img' aria-label='Score {s:.0f} of 100'>"
                     f"<div class='fill' style='width:{s:.1f}%'></div></div>"
                     f"<div class='score'>{s:.0f}<small> / 100</small></div></div>")
        else:
            weight = "Left out of the overall grade"
            meter = ""
        extra = ""
        if k == "rules":
            extra = ("<p class='aside'>This area counts what is in your rules files (size, repeats, old dates, vague words). "
                     "It cannot judge how well they read. That is what the AI step is for.</p>")
        areas.append(
            f"<li class='area {cc}'><div class='area-head'><div><h3>{e(c['name'])}</h3>"
            f"<div class='weight'>{e(weight)}</div></div><div class='chip'>{e(c['letter'])}</div></div>"
            f"<div>{meter}<ul class='finds'>{lis or '<li class=ok>Nothing to flag.</li>'}</ul>{extra}</div></li>")

    fixes = "".join(
        f"<li><div class='fix-title'>{e(x['fix'])}</div>"
        f"<div class='fix-why'><span class='tag'>{e(cats.get(x['category'], {}).get('name', ''))}</span>{e(x['why'])}</div></li>"
        for x in r["top_fixes"]
    ) or "<li class='empty'>Nothing major to fix. Nice work.</li>"

    rf_rows = "".join(
        f"<tr><td>{e(x['label'])}{(' <span class=muted>(also ' + e(', '.join(x['also'])) + ')</span>') if x['also'] else ''}</td>"
        f"<td>{e(', '.join('Claude' if t == 'claude' else 'Codex' for t in x['tools']))}</td>"
        f"<td class='n'>{x['words']:,}</td><td class='n'>{x['tokens']:,}</td><td class='n'>{x['dup_lines']}</td></tr>"
        for x in r["rules_files"]) or "<tr><td colspan=5>None found.</td></tr>"
    rf_paths = "".join(f"<li><code>{e(x['path'])}</code></li>" for x in r["rules_files"])

    ctx_rows = "".join(
        f"<tr><td>{'Claude Code' if h == 'claude' else 'Codex'}</td><td class='n'>{s['skills']}</td><td class='n'>{s['plugins']}</td>"
        f"<td class='n'>{s['mcp']}</td><td class='n'>{s['load_tokens']:,}</td></tr>" for h, s in r["context"].items())
    cap_notes = "".join(
        f"<li>{'Claude Code' if h == 'claude' else 'Codex'}: "
        + e(s["cap_note"] or "no limit on skill text found, so this estimate may run high") + "</li>"
        for h, s in r["context"].items())
    if cap_notes:
        cap_notes = ("<ul class='est'>" + cap_notes + "<li>Each MCP server is counted as about 500 tokens. "
                     "This is a rough guess.</li></ul>")

    notes = ""
    if r["notes"]:
        sign = {1: "raised by one letter", -1: "lowered by one letter", 0: "not changed"}[o["adjust"]]
        notes = ("<section><h2>Reading your rules</h2><p class='muted'>Your AI read your rules files and added these notes. "
                 f"This step can move the overall grade by one letter at most. It was {sign}.</p><ul class='notes'>"
                 + "".join(f"<li>{e(n)}</li>" for n in r["notes"]) + "</ul></section>")
    caps = ""
    if o["caps"]:
        caps = "<ul class='caps'>" + "".join(f"<li>{e(c)}</li>" for c in o["caps"]) + "</ul>"

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:">
<meta name="color-scheme" content="light only">
<title>Agent Report Card: {e(letter)}</title>
<style>{REPORT_CSS}</style></head>
<body><main>
<div class="topbar">
  <span class="brand">{LOGO_SVG}Agent Report Card</span>
  <span class="by">by Taylor at <a href="https://withmana.ai">Mana</a></span>
</div>

<header class="sheet hero {gcls}">
  <div class="mark">
    <svg viewBox="0 0 120 120" aria-hidden="true"><circle class="ring-track" cx="60" cy="60" r="52" fill="none" stroke-width="7"/>
    <circle class="ring-fill" cx="60" cy="60" r="52" fill="none" stroke-width="7" stroke-linecap="round" stroke-dasharray="{dash}"/></svg>
    <div class="letter">{e(letter)}</div>
  </div>
  <div>
    <p class="eyebrow">Overall grade</p>
    <h1>Your AI coding setup gets {article} <em>{e(letter)}</em>.</h1>
    <ul class="meta"><li>Score <b>{score:.0f}</b> of 100</li><li>{e(tools)}</li><li>Checked {e(_nice_date(r['date']))}</li></ul>
    <div class="trust">{LOCK_SVG}Made on your computer. Nothing was uploaded or sent anywhere.</div>
    {caps}
  </div>
  <ul class="subjects" aria-label="Grades by area">{subjects}</ul>
</header>

<section>
<h2>Fix these first</h2>
<ol class="sheet fixes">{fixes}</ol>
</section>

<section>
<h2>Grades by area <small>weighted to make the overall grade</small></h2>
<ul class="sheet areas">{''.join(areas)}</ul>
</section>

{notes}

<section>
<h2>What we looked at</h2>
<div class="tables">
<div class="sheet panel scroll"><table><tr><th>Rules file</th><th>Read by</th><th class="n">Words</th><th class="n">Tokens (about)</th><th class="n">Repeated lines</th></tr>{rf_rows}</table></div>
<div class="sheet panel scroll"><table><tr><th>Tool</th><th class="n">Skills on</th><th class="n">Plugins</th><th class="n">MCP servers</th><th class="n">Loaded before you type (tokens, about)</th></tr>{ctx_rows or '<tr><td colspan=5>No tool settings found.</td></tr>'}</table></div>
</div>
{cap_notes}
<details><summary>Show file locations</summary><ul>{rf_paths or '<li>None</li>'}</ul><p>Project checked: <code>{e(r['project_path'])}</code></p></details>
</section>

<section>
<h2>Share your grade</h2>
<p class="muted share-intro">This card shows only grades and counts. No file names, folder names, project names or file contents. Screenshot it to share.</p>
{share_card_html(r['share'], o['score'])}
</section>

<div class="cta">
  <div>
    <p class="lead">Want this fixed for you in a day?</p>
    <p class="sub">Setting up a whole team? Ask about the <a href="{e(cfg['bootcamp_url'])}">Mana AI Bootcamp</a>.</p>
  </div>
  <a class="btn" href="{e(cfg['setup_day_url'])}">See Setup Day</a>
</div>

<footer>
  <p>How grades work: five areas are scored from 0 to 100 and weighted (rules files 30%, safety 25%, context load 20%, project setup 15%, memory 10%).
  An area marked "not graded" is left out and the rest are re-weighted.
  A is 90 or more, B 80, C 70, D 60, below that F. The same setup always gets the same scores. Your AI's read of your rules can move the overall grade by one letter at most.</p>
  <p>Agent Report Card {e(r['version'])}. Secrets are counted, never shown.</p>
</footer>
</main></body></html>
"""


def terminal_summary(r: dict, out_file: Path | None) -> str:
    o = r["overall"]
    lines = [f"Agent Report Card: overall {o['letter']} ({o['score']:.0f}/100)"]
    for c in r["categories"].values():
        lines.append(f"  {c['name']:<14} {c['letter']}" + (f"  ({c['score']:.0f})" if c["graded"] else ""))
    for c in o["caps"]:
        lines.append(f"  Note: {c}")
    if r["top_fixes"]:
        lines.append("Fix these first:")
        for i, x in enumerate(r["top_fixes"], 1):
            lines.append(f"  {i}. {x['fix']}")
    if out_file:
        lines.append(f"Report: {out_file}")
    lines.append("Everything ran on this computer. Nothing was sent anywhere.")
    return "\n".join(lines)


def default_out_dir() -> Path:
    """A folder in the user's own home, never inside the project being checked."""
    d = Path.home() / "agent-report-card"
    try:
        d.mkdir(exist_ok=True)
        probe = d / ".write-test"
        probe.write_text("")
        probe.unlink()
        return d
    except OSError:
        return Path(tempfile.gettempdir()) / "agent-report-card"


def report_name(project: Path, explicit_out: bool) -> str:
    if explicit_out:
        return "report-card.html"
    slug = re.sub(r"[^A-Za-z0-9]+", "-", project.name).strip("-").lower() or "home"
    return f"report-card-{slug}.html"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Grade your Claude Code / Codex setup. Runs locally, sends nothing.")
    ap.add_argument("--home", default=os.environ.get("ARC_HOME") or str(Path.home()), help="Home folder to check (default: yours)")
    ap.add_argument("--project", default=os.environ.get("ARC_PROJECT") or os.getcwd(), help="Project folder to check (default: current folder)")
    ap.add_argument("--out", default=os.environ.get("ARC_OUT"), help="Folder for the report (default: ~/agent-report-card)")
    ap.add_argument("--today", help="Date to grade against, YYYY-MM-DD (default: today)")
    ap.add_argument("--adjust", type=int, default=0, choices=[-1, 0, 1], help="Qualitative adjustment from reading the rules: -1, 0 or 1 letter")
    ap.add_argument("--note", action="append", default=[], help="Short qualitative note (up to 3)")
    ap.add_argument("--json", action="store_true", help="Print the facts as JSON")
    ap.add_argument("--no-html", action="store_true", help="Do not write the HTML report")
    args = ap.parse_args(argv)

    home = Path(os.path.expanduser(args.home)).absolute()
    project = Path(os.path.expanduser(args.project)).absolute()
    today = dt.date.fromisoformat(args.today) if args.today else dt.date.today()
    result = scan(home, project, today, args.adjust, args.note)

    out_file = None
    if not args.no_html:
        out_dir = Path(os.path.expanduser(args.out)) if args.out else default_out_dir()
        out_dir.mkdir(parents=True, exist_ok=True)
        out_file = (out_dir / report_name(project, bool(args.out))).absolute()
        out_file.write_text(render_html(result, load_config()), encoding="utf-8")

    if args.json:
        print(json.dumps(result, indent=2, default=list))
    else:
        print(terminal_summary(result, out_file))
    return 0


if __name__ == "__main__":
    sys.exit(main())
