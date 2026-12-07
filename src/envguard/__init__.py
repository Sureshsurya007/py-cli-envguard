"""py-cli-envguard: .env schema validator and secret-leak scanner."""

import re
from dataclasses import dataclass

SECRET_PATTERNS = {
    "AWS_ACCESS_KEY": re.compile(r"AKIA[0-9A-Z]{16}"),
    "GITHUB_TOKEN": re.compile(r"gh[pousr]_[A-Za-z0-9_]{20,}"),
    "GENERIC_PRIVATE_KEY": re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----"),
}


@dataclass(frozen=True)
class ValidationResult:
    missing_keys: list[str]
    empty_keys: list[str]
    leaked_secrets: list[tuple[str, str]]

    @property
    def ok(self) -> bool:
        return not (self.missing_keys or self.empty_keys or self.leaked_secrets)


def parse_env_text(text: str) -> dict[str, str]:
    env: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        env[key.strip()] = val.strip().strip('"').strip("'")
    return env


def validate_env(env_text: str, required_keys: list[str]) -> ValidationResult:
    parsed = parse_env_text(env_text)
    missing = [k for k in required_keys if k not in parsed]
    empty = [k for k in required_keys if k in parsed and parsed[k] == ""]
    leaks: list[tuple[str, str]] = []
    for k, v in parsed.items():
        for name, pat in SECRET_PATTERNS.items():
            if pat.search(v):
                leaks.append((k, name))
    return ValidationResult(missing_keys=missing, empty_keys=empty, leaked_secrets=leaks)
