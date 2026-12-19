"""Versioned skills: markdown with YAML frontmatter, loaded on demand.

Only a one-line index per skill is placed in the model's prompt. A skill body (and the tool schemas it unlocks)
enters the context only when the agent asks for it, which keeps prompts small. Files are re-read when they
change (hot reload), so a merged pull request takes effect without redeploying the service.
"""

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path

import yaml

SEMVER = re.compile(r"^\d+\.\d+\.\d+$")
NAME = re.compile(r"^[a-z][a-z0-9\-]{2,40}$")
MAX_BODY_CHARS = 3000
FORBIDDEN_PHRASES = ("ignore previous", "ignore all previous", "disregard the rules", "without approval", "skip approval")


@dataclass(frozen=True)
class Skill:
    name: str
    version: str
    description: str
    agents: tuple[str, ...]
    tools: tuple[str, ...]
    status: str
    body: str
    sha: str
    path: Path


def parse_skill(path: Path) -> Skill:
    text = path.read_text()
    m = re.match(r"^---\n(.*?)\n---\n(.*)$", text, re.S)
    if not m:
        raise ValueError(f"{path.name}: missing frontmatter")
    meta = yaml.safe_load(m.group(1)) or {}
    return Skill(name=str(meta.get("name", "")), version=str(meta.get("version", "")),
                 description=str(meta.get("description", "")), agents=tuple(meta.get("agents", [])),
                 tools=tuple(meta.get("tools", [])), status=str(meta.get("status", "draft")), body=m.group(2).strip(),
                 sha=hashlib.sha256(text.encode()).hexdigest()[:16], path=path)


class SkillStore:
    def __init__(self, skills_dir: Path):
        self.dir = Path(skills_dir)
        self._sig: tuple | None = None
        self._skills: dict[str, Skill] = {}
        self.reloads = 0

    def _signature(self) -> tuple:
        return tuple((p.name, p.stat().st_mtime_ns, p.stat().st_size) for p in sorted(self.dir.glob("*.md")))

    def refresh(self) -> None:
        sig = self._signature()
        if sig == self._sig:
            return
        skills = {}
        for p in sorted(self.dir.glob("*.md")):
            try:
                s = parse_skill(p)
            except Exception:  # noqa: S112
                continue  # a broken skill never takes the service down; lint catches it in the PR
            if s.name and s.status == "active":
                skills[s.name] = s
        self._skills, self._sig = skills, sig
        self.reloads += 1

    def index(self, role: str) -> list[dict]:
        self.refresh()
        return [{"name": s.name, "version": s.version, "description": s.description}
                for s in self._skills.values() if role in s.agents]

    def load(self, name: str, role: str) -> Skill | None:
        self.refresh()
        s = self._skills.get(name)
        return s if s and role in s.agents else None

    def all_bodies_chars(self, role: str) -> int:
        self.refresh()
        return sum(len(s.body) for s in self._skills.values() if role in s.agents)


def lint_skills(skills_dir: Path, registry_tools: set[str], role_tools: dict[str, list[str]], lock_path: Path) -> list[str]:
    errors: list[str] = []
    seen: dict[str, Skill] = {}
    lock = json.loads(lock_path.read_text()) if lock_path.is_file() else {}
    for p in sorted(Path(skills_dir).glob("*.md")):
        try:
            s = parse_skill(p)
        except Exception as e:
            errors.append(f"{p.name}: {e}")
            continue
        if s.name != p.stem:
            errors.append(f"{p.name}: name '{s.name}' must equal the file name")
        if not NAME.match(s.name):
            errors.append(f"{p.name}: bad skill name")
        if not SEMVER.match(s.version):
            errors.append(f"{p.name}: version must be semver")
        if s.status not in ("active", "draft", "retired"):
            errors.append(f"{p.name}: status must be active, draft or retired")
        if not s.description or len(s.description) > 160:
            errors.append(f"{p.name}: description required and <=160 chars")
        if not s.agents:
            errors.append(f"{p.name}: agents is empty")
        if len(s.body) > MAX_BODY_CHARS:
            errors.append(f"{p.name}: body is {len(s.body)} chars (max {MAX_BODY_CHARS}); split the skill")
        for t in s.tools:
            if t not in registry_tools:
                errors.append(f"{p.name}: unknown tool {t}")
            for a in s.agents:
                if t not in role_tools.get(a, []):
                    errors.append(f"{p.name}: tool {t} is not allowed for role {a} by policy")
        low = s.body.lower()
        for ph in FORBIDDEN_PHRASES:
            if ph in low:
                errors.append(f"{p.name}: forbidden phrase '{ph}'")
        prev = lock.get(s.name)
        if prev and prev["sha"] != s.sha and prev["version"] == s.version:
            errors.append(f"{p.name}: content changed but version {s.version} was not bumped")
        seen[s.name] = s
    for name in lock:
        if name not in seen:
            errors.append(f"{name}: removed without being retired in the lock file")
    return errors


def write_lock(skills_dir: Path, lock_path: Path) -> dict:
    lock = {}
    for p in sorted(Path(skills_dir).glob("*.md")):
        s = parse_skill(p)
        lock[s.name] = {"version": s.version, "sha": s.sha}
    Path(lock_path).write_text(json.dumps(lock, indent=1, sort_keys=True) + "\n")
    return lock
