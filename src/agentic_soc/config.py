import os
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


@dataclass(frozen=True)
class Settings:
    root: Path = ROOT
    runtime_dir: Path = field(default_factory=lambda: Path(os.environ.get("RUNTIME_DIR", "runtime")))
    skills_dir: Path = field(default_factory=lambda: Path(os.environ.get("SKILLS_DIR", str(ROOT / "skills"))))
    policy_dir: Path = field(default_factory=lambda: Path(os.environ.get("POLICY_DIR", str(ROOT / "policy"))))
    data_dir: Path = field(default_factory=lambda: Path(os.environ.get("DATA_DIR", str(ROOT / "data" / "synthetic"))))
    anthropic_model: str = field(default_factory=lambda: os.environ.get("ANTHROPIC_MODEL", "claude-sonnet-5-5"))
    structured_method: str = field(default_factory=lambda: os.environ.get("STRUCTURED_METHOD", "json_schema"))
    anthropic_api_key: str = field(default_factory=lambda: os.environ.get("ANTHROPIC_API_KEY", ""))
    gateway_secret: str = field(default_factory=lambda: os.environ.get("GATEWAY_SECRET", ""))


def get_settings() -> Settings:
    return Settings()
