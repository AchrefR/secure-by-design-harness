from dataclasses import dataclass

from .model import Architecture

INSECURE_PROTOCOLS = {"http", "ftp", "telnet"}


@dataclass
class Threat:
    flow_id: str
    boundary: str      # ex: "internet -> dmz"
    category: str      # Spoofing, Tampering, Repudiation, ...
    reason: str
    blocking: bool     # True = doit faire échouer la CI


def enumerate_threats(arch: Architecture) -> list:
    threats = []

    for f in arch.flows:
        # On ne regarde que les flux qui traversent une frontière de confiance
        if not f.crosses_boundary:
            continue

        boundary = f"{f.source_zone} -> {f.target_zone}"

        def add(category, reason, blocking):
            threats.append(Threat(f.id, boundary, category, reason, blocking))

        if not f.auth:
            add("Spoofing", "aucune authentification", True)
            add("Elevation of privilege",
                "un appelant anonyme peut atteindre une fonction privilégiée", True)
        if not f.rate_limit:
            add("Denial of service", "aucune limitation de débit", True)
        if not f.audit_log:
            add("Repudiation", "aucune journalisation d'audit", True)
        if f.protocol.lower() in INSECURE_PROTOCOLS:
            add("Tampering", f"protocole non chiffré ({f.protocol})", False)
            add("Information disclosure",
                f"données lisibles en transit ({f.protocol})", False)

    return threats