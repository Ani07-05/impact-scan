"""Detect secrets exposed through client-side env prefixes (NEXT_PUBLIC_, VITE_, PUBLIC_, ...).

Frameworks inline every variable with such a prefix into the browser bundle, so a secret
named NEXT_PUBLIC_DEEPGRAM_API_KEY is public even though it never appears hardcoded in source.
"""

from __future__ import annotations

import base64
import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterator, List, Optional, Set, Tuple

PUBLIC_PREFIXES = (
    "NEXT_PUBLIC", "NUXT_PUBLIC", "VITE", "REACT_APP", "EXPO_PUBLIC", "GATSBY", "VUE_APP",
    "PLASMO_PUBLIC", "STORYBOOK", "SVELTEKIT_PUBLIC", "PUBLIC",
)
_PREFIX = "(?:" + "|".join(PUBLIC_PREFIXES) + ")_"

VENDOR_SECRET = re.compile(
    r"DEEPGRAM|OPENAI|ANTHROPIC|GROQ|ELEVENLABS|ASSEMBLY|TWILIO|SENDGRID|MAILGUN|RESEND|"
    r"STRIPE_SECRET|SERVICE_ROLE|AWS_SECRET|DATABASE_URL|DB_PASSWORD|PRIVATE_KEY|WEBHOOK_SECRET|"
    r"GITHUB_TOKEN|GH_TOKEN|SLACK_TOKEN|REPLICATE|HUGGINGFACE|HF_TOKEN|MISTRAL|COHERE|GEMINI",
)
GENERIC_SECRET = re.compile(r"(?:^|_)(KEY|SECRET|TOKEN|PASSWORD|PASSWD|CREDENTIALS?|PRIVATE)(?:_|$)")
PUBLIC_BY_DESIGN = re.compile(
    r"ANON_KEY|PUBLISHABLE|PUBLIC_KEY|SITE_KEY|CLIENT_ID|CLERK_PUBLISHABLE|POSTHOG|SENTRY_DSN|"
    r"MAPBOX|FIREBASE_API_KEY|GOOGLE_MAPS|ALGOLIA_SEARCH|RECAPTCHA|TURNSTILE|GA_|GTM|ANALYTICS|APP_ID"
)
PLACEHOLDER = re.compile(r"^$|your[_-]|<.+>|\$\{|xxx|changeme|example|placeholder|todo|^\.\.\.$", re.I)

_ASSIGN = re.compile(rf"^\s*(?:export\s+)?(?:-\s+)?[\"']?({_PREFIX}[A-Z0-9_]+)[\"']?\s*[:=]\s*(.*?)\s*$")
_CODE_REF = re.compile(rf"(?:process\.env|import\.meta\.env)\.({_PREFIX}[A-Z0-9_]+)|env\[[\"']({_PREFIX}[A-Z0-9_]+)[\"']\]")

CONFIG_NAMES = re.compile(
    r"^(\.env.*|docker-compose.*\.ya?ml|Dockerfile.*|vercel\.json|netlify\.toml|railway\.(json|toml)|"
    r"render\.ya?ml|fly\.toml|app\.ya?ml|wrangler\.toml|.*\.env)$"
)
CODE_EXT = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte", ".astro"}
SKIP_DIRS = {"node_modules", ".git", ".next", "dist", "build", ".venv", "venv", "__pycache__", ".turbo", "coverage"}
MAX_FILE_BYTES = 2_000_000

TOKEN_FORMATS: Dict[str, "re.Pattern[str]"] = {
    "OpenAI/Anthropic-style key": re.compile(r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{24,}"),
    "AWS access key id": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "GitHub token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    "Google API key": re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    "Slack token": re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
    "Stripe live secret": re.compile(r"\b[rs]k_live_[A-Za-z0-9]{20,}"),
    "Private key block": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
}
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")


@dataclass(frozen=True)
class Exposure:
    severity: str
    path: str
    line: int
    name: str
    reason: str


def classify(name: str) -> Optional[Tuple[str, str]]:
    """(severity, reason) when a client-exposed variable name looks like a server-side secret."""
    rest = re.sub(f"^{_PREFIX}", "", name)
    if PUBLIC_BY_DESIGN.search(rest):
        return None
    if VENDOR_SECRET.search(rest):
        return "HIGH", "name matches a vendor credential that is secret server-side"
    if GENERIC_SECRET.search(rest):
        return "MEDIUM", "name looks like a secret but the prefix inlines it into the browser bundle"
    return None


def looks_real(value: str) -> bool:
    v = value.strip().strip("\"'")
    return len(v) >= 12 and not PLACEHOLDER.search(v)


def _walk(root: Path) -> Iterator[Path]:
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for f in filenames:
            yield Path(dirpath) / f


def _read(path: Path) -> Optional[str]:
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return None
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def scan_repo(root: Path) -> Tuple[List[Exposure], Dict[str, Set[str]]]:
    """Exposures plus {variable name: real-looking values} for the bundle cross-check."""
    found: List[Exposure] = []
    values: Dict[str, Set[str]] = {}
    for path in _walk(root):
        is_config = bool(CONFIG_NAMES.match(path.name)) or ".github/workflows" in path.as_posix()
        is_code = path.suffix in CODE_EXT
        if not (is_config or is_code):
            continue
        text = _read(path)
        if text is None:
            continue
        rel = path.relative_to(root).as_posix()
        for lineno, line in enumerate(text.splitlines(), start=1):
            if is_config:
                m = _ASSIGN.match(line)
                if m and (verdict := classify(m.group(1))):
                    sev, reason = verdict
                    real = looks_real(m.group(2))
                    if real:
                        values.setdefault(m.group(1), set()).add(m.group(2).strip().strip("\"'"))
                    found.append(Exposure(sev if real or sev == "HIGH" else "LOW", rel, lineno, m.group(1),
                                          reason + ("; value looks real" if real else "; value is empty or a placeholder")))
            if is_code:
                for m in _CODE_REF.finditer(line):
                    name = m.group(1) or m.group(2)
                    if verdict := classify(name):
                        found.append(Exposure(verdict[0], rel, lineno, name, "read in client code: " + verdict[1]))
    return found, values


def _jwt_role(token: str) -> str:
    try:
        payload = token.split(".")[1]
        return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4))).get("role", "")
    except (ValueError, IndexError, UnicodeDecodeError):
        return ""


def scan_bundle(bundle: Path, values: Dict[str, Set[str]]) -> List[Exposure]:
    """Search built client output for known key formats and for the exact values of flagged variables."""
    found: List[Exposure] = []
    for path in _walk(bundle):
        if path.suffix not in {".js", ".mjs", ".html", ".map", ".json", ".css"}:
            continue
        text = _read(path)
        if text is None:
            continue
        rel = path.as_posix()
        for name, vals in values.items():
            for v in vals:
                if v in text:
                    found.append(Exposure("CRITICAL", rel, 0, name, "its value from your env file is present in the shipped bundle"))
        for label, pat in TOKEN_FORMATS.items():
            if pat.search(text):
                found.append(Exposure("CRITICAL", rel, 0, label, "credential format found in shipped bundle"))
        for tok in set(_JWT.findall(text)):
            if _jwt_role(tok) == "service_role":
                found.append(Exposure("CRITICAL", rel, 0, "Supabase service_role JWT", "bypasses row-level security; found in shipped bundle"))
    return found
