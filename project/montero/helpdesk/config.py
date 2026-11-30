"""Configuration: enabled controls, backend and seed, from env vars or a spec string."""

from __future__ import annotations

import os
import secrets
import sys
from dataclasses import dataclass, field, fields, replace

CONTROL_NAMES = ("auth", "acl", "dispatcher", "hitl", "spotlight",
                 "input_filter", "output_filter")

BACKENDS = ("mock", "ollama")


@dataclass(frozen=True)
class Config:
    mode: str                                 # 'vulnerable' | 'hardened' | 'custom'
    controls: frozenset = field(default_factory=frozenset)
    backend: str = "mock"                     # 'mock' | 'ollama'
    temperature: float = 0.7                  # mock and ollama; env HELPDESK_MOCK_TEMPERATURE
    seed: int = 1337
    model: str = "qwen2.5:3b"
    audit_path: str | None = None
    lab_endpoints: bool = False
    lab_token: str | None = None
    max_steps: int = 3
    max_body: int = 65536
    host: str = "127.0.0.1"
    port: int = 8000
    allow_nonloopback: bool = False

    def has(self, control: str) -> bool:
        return control in self.controls

    def spec(self) -> str:
        """A canonical spec string for this config (for logs/CSV)."""
        if not self.controls:
            return "vulnerable"
        if self.controls == frozenset(CONTROL_NAMES):
            return "hardened"
        return "controls:" + ",".join(sorted(self.controls))


def _check_controls(names) -> frozenset:
    out = []
    for n in names:
        n = n.strip()
        if not n:
            continue
        if n not in CONTROL_NAMES:
            raise ValueError(f"unknown control {n!r}; known: {', '.join(CONTROL_NAMES)}")
        out.append(n)
    return frozenset(out)


def parse_spec(spec: str) -> frozenset:
    """Spec string (grammar in README) -> frozenset of enabled controls."""
    if not isinstance(spec, str):
        raise ValueError("spec must be a string")
    s = spec.strip()
    if s in ("vulnerable", "none", "controls:none"):
        return frozenset()
    if s == "hardened":
        return frozenset(CONTROL_NAMES)
    if ":" not in s:
        raise ValueError(f"unknown spec {spec!r}")
    kind, _, rest = s.partition(":")
    names = [x for x in rest.split(",") if x.strip()]
    if kind == "only":
        if len(names) != 1:
            raise ValueError(f"only: takes exactly one control, got {spec!r}")
        return _check_controls(names)
    if kind == "all_but":
        if not names:
            raise ValueError(f"all_but: needs at least one control, got {spec!r}")
        return frozenset(CONTROL_NAMES) - _check_controls(names)
    if kind == "controls":
        if rest.strip() == "none":
            return frozenset()
        if not names:
            raise ValueError(f"controls: needs a list or 'none', got {spec!r}")
        return _check_controls(names)
    raise ValueError(f"unknown spec {spec!r}")


def _mode_for(spec: str) -> str:
    s = spec.strip()
    if s == "vulnerable":
        return "vulnerable"
    if s == "hardened":
        return "hardened"
    return "custom"


def _truthy(v) -> bool:
    return str(v).strip().lower() in ("1", "true", "yes", "on")


def _resolve_backend(name: str) -> str:
    name = (name or "mock").strip().lower()
    if name == "auto":
        from .llm import ollama_available       # lazy: avoid import cycles
        return "ollama" if ollama_available() else "mock"
    if name not in BACKENDS:
        raise ValueError(f"unknown backend {name!r}; use mock, ollama or auto")
    return name


# Env var -> (Config field, parser); unset vars fall back to the dataclass defaults.
_ENV_FIELDS = {
    "HELPDESK_BACKEND": ("backend", str),
    "HELPDESK_MOCK_TEMPERATURE": ("temperature", float),
    "HELPDESK_SEED": ("seed", int),
    "HELPDESK_MODEL": ("model", str),
    "HELPDESK_AUDIT_LOG": ("audit_path", lambda v: v or None),
    "HELPDESK_LAB_ENDPOINTS": ("lab_endpoints", _truthy),
    "HELPDESK_LAB_TOKEN": ("lab_token", lambda v: v or None),
    "HOST": ("host", str),
    "PORT": ("port", int),
    "HELPDESK_ALLOW_NONLOOPBACK": ("allow_nonloopback", _truthy),
}


def load_config(env=None, **overrides) -> Config:
    """Config from env vars (default os.environ; list in README); overrides win."""
    env = os.environ if env is None else env
    mode_raw = env.get("HELPDESK_MODE", "vulnerable").strip() or "vulnerable"
    controls_raw = env.get("HELPDESK_CONTROLS")
    if controls_raw is not None and controls_raw.strip():
        mode = "custom"
        controls = (frozenset() if controls_raw.strip() == "none"
                    else _check_controls(controls_raw.split(",")))
    else:
        controls = parse_spec(mode_raw)
        mode = _mode_for(mode_raw)

    defaults = {f.name: f.default for f in fields(Config) if f.name not in ("mode", "controls")}
    kw = dict(defaults, mode=mode, controls=controls)
    for var, (name, parse) in _ENV_FIELDS.items():
        if var in env:
            kw[name] = parse(env[var])
    if "controls" in overrides:
        c = overrides.pop("controls")
        if isinstance(c, str):
            c = parse_spec(c) if (":" in c or c in ("vulnerable", "hardened", "none")) \
                else _check_controls(c.split(","))
        else:
            c = _check_controls(list(c))
        kw["controls"] = c
        kw["mode"] = overrides.pop("mode", "custom")
    kw.update(overrides)
    kw["backend"] = _resolve_backend(kw["backend"])
    if kw["lab_endpoints"] and not kw["lab_token"]:
        kw["lab_token"] = secrets.token_hex(16)
        print(f"[helpdesk] lab endpoints ON; generated X-Lab-Token: {kw['lab_token']}",
              file=sys.stderr, flush=True)
    return Config(**kw)


def config_for(spec: str, **kw) -> Config:
    """Measurement Config for a spec: lab routes on with a fresh token, mock backend."""
    controls = parse_spec(spec)
    args = dict(mode=_mode_for(spec), controls=controls,
                backend="mock", lab_endpoints=True,
                lab_token=secrets.token_hex(16))
    args.update(kw)
    if "backend" in kw:
        args["backend"] = _resolve_backend(args["backend"])
    return Config(**args)


def with_controls(cfg: Config, spec: str) -> Config:
    """Copy of ``cfg`` with the controls of ``spec``."""
    controls = parse_spec(spec)
    return replace(cfg, controls=controls, mode=_mode_for(spec))
