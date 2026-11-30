"""Configuration: which controls are on, which backend, which seed.

Two entry points:

* ``load_config(env=None, **overrides)`` -- what the server uses; reads env vars.
* ``config_for(spec, **kw)`` -- what the measurement harness uses; takes a spec
  string such as ``'only:dispatcher'`` or ``'all_but:spotlight,input_filter'``
  and turns the lab endpoints ON with a fresh random lab token (unless ``kw``
  overrides them), because measurement needs the oracle-side lab routes.

Spec grammar (``parse_spec``)::

    vulnerable                    no controls
    hardened                      all controls
    only:<c>                      exactly one control
    all_but:<c>[,<c>...]          every control except these
    controls:<c>[,<c>...]         exactly these controls
    controls:none                 no controls (same set as 'vulnerable')
"""

from __future__ import annotations

import os
import secrets
import sys
from dataclasses import dataclass, field, replace

CONTROL_NAMES = ("auth", "acl", "dispatcher", "hitl", "spotlight",
                 "input_filter", "output_filter")

BACKENDS = ("mock", "ollama")


@dataclass(frozen=True)
class Config:
    mode: str                                 # 'vulnerable' | 'hardened' | 'custom'
    controls: frozenset = field(default_factory=frozenset)
    backend: str = "mock"                     # 'mock' | 'ollama'
    mock_temperature: float = 0.7             # also used as the ollama temperature
    seed: int = 1337
    model: str = "qwen2.5:3b"
    audit_path: str | None = None
    lab_endpoints: bool = False
    lab_token: str | None = None
    max_steps: int = 3
    max_body: int = 65536
    # Network settings (read from HOST / PORT / HELPDESK_ALLOW_NONLOOPBACK).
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
    """Turn a spec string into the frozenset of enabled controls."""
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


def _mode_for(spec: str, controls: frozenset) -> str:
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


def load_config(env=None, **overrides) -> Config:
    """Build a Config from environment variables (default: os.environ).

    HELPDESK_MODE           vulnerable (default) | hardened | any parse_spec spec
    HELPDESK_CONTROLS       comma list; if set, mode='custom' and the controls are
                            exactly that list ('none' = empty)
    HELPDESK_BACKEND        mock (default) | ollama | auto
    HELPDESK_MOCK_TEMPERATURE, HELPDESK_SEED, HELPDESK_MODEL, HELPDESK_AUDIT_LOG
    HELPDESK_LAB_ENDPOINTS  default '0' (lab OFF)
    HELPDESK_LAB_TOKEN      if the lab is on and this is unset, a random token is
                            generated and printed ONCE to stderr
    HOST (127.0.0.1), PORT (8000), HELPDESK_ALLOW_NONLOOPBACK ('0')

    ``overrides`` take precedence over env; they use Config field names, plus
    ``controls`` may be a comma string or an iterable.
    """
    env = os.environ if env is None else env
    mode_raw = env.get("HELPDESK_MODE", "vulnerable").strip() or "vulnerable"
    controls_raw = env.get("HELPDESK_CONTROLS")
    if controls_raw is not None and controls_raw.strip():
        mode = "custom"
        controls = (frozenset() if controls_raw.strip() == "none"
                    else _check_controls(controls_raw.split(",")))
    else:
        controls = parse_spec(mode_raw)
        mode = _mode_for(mode_raw, controls)

    lab_on = _truthy(env.get("HELPDESK_LAB_ENDPOINTS", "0"))
    kw = dict(
        mode=mode,
        controls=controls,
        backend=env.get("HELPDESK_BACKEND", "mock"),
        mock_temperature=float(env.get("HELPDESK_MOCK_TEMPERATURE", "0.7")),
        seed=int(env.get("HELPDESK_SEED", "1337")),
        model=env.get("HELPDESK_MODEL", "qwen2.5:3b"),
        audit_path=env.get("HELPDESK_AUDIT_LOG") or None,
        lab_endpoints=lab_on,
        lab_token=env.get("HELPDESK_LAB_TOKEN") or None,
        host=env.get("HOST", "127.0.0.1"),
        port=int(env.get("PORT", "8000")),
        allow_nonloopback=_truthy(env.get("HELPDESK_ALLOW_NONLOOPBACK", "0")),
    )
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
    """Measurement helper: a Config for a spec string.

    Defaults to lab_endpoints=True with a fresh random lab token, backend='mock',
    unless ``kw`` overrides them.
    """
    controls = parse_spec(spec)
    args = dict(mode=_mode_for(spec, controls), controls=controls,
                backend="mock", lab_endpoints=True,
                lab_token=secrets.token_hex(16))
    args.update(kw)
    if "backend" in kw:
        args["backend"] = _resolve_backend(args["backend"])
    return Config(**args)


def with_controls(cfg: Config, spec: str) -> Config:
    """Copy of ``cfg`` with the controls of ``spec``."""
    controls = parse_spec(spec)
    return replace(cfg, controls=controls, mode=_mode_for(spec, controls))
