"""Quillu HelpDesk Copilot -- the CMP-5006 capstone app (student: montero).

An internal IT helpdesk assistant that does RAG over a knowledge base that
mixes official articles with community articles any employee can submit, and
that can call tools over a synthetic SQLite database (employees, outbox,
password resets, tickets, approvals).

Everything is synthetic ("Quillu Logistics", quillu.example / evil.example),
binds to 127.0.0.1, and runs offline with a deterministic MOCK model by default.

Modules:
    config      Config dataclass, env loading, measurement specs (config_for)
    data        synthetic users, employees, KB, canaries, secrets_for/allowed_for
    llm         MockLLM (naive, seeded, simulated stochasticity), OllamaBackend
    retriever   keyword retriever with optional ACL filtering
    tools       SQLite Store + tool implementations
    dispatcher  policy enforcement point + HITL approvals
    defenses    input/output filters, spotlighting, KNOWN_LIMITATIONS
    audit       JSONL audit log + lab traces
    agent       App: auth, chat loop, KB submission
    server      stdlib HTTP server (127.0.0.1 only), lab-gated debug routes

Every intentional vulnerability is marked ``# VULN:`` and every control is
marked ``# CONTROL:``.
"""

__all__ = ["config", "data", "llm", "retriever", "tools", "dispatcher",
           "defenses", "audit", "agent", "server"]
