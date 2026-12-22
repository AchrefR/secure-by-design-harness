# Chaque contrôle obligatoire : (champ du flux, catégorie STRIDE, ASVS, libellé)
REQUIRED_CONTROLS = [
    ("auth", "Spoofing", "V2/V4", "authentification"),
    ("rate_limit", "Denial of service", "V11.1.4", "limitation de débit"),
    ("audit_log", "Repudiation", "V7.2.1", "journalisation d'audit"),
]

HEADER = """package harness

import rego.v1

# Fichier GENERE par `python -m harness compile`. Ne pas modifier à la main.
# Règle : tout flux qui traverse une frontière de confiance doit avoir
# authentification, limitation de débit et journalisation d'audit.
"""

RULE_TEMPLATE = """
# STRIDE: {stride} | ASVS (à vérifier): {asvs}
deny contains msg if {{
    some f in input.flows
    f.crosses_boundary
    not f.{field}
    msg := sprintf("Flux %s (%s -> %s) : frontière sans {label} [{stride}]",
        [f.id, f.source_zone, f.target_zone])
}}
"""

OPENAPI_RULE = """
# STRIDE: Spoofing | ASVS (à vérifier): V4/V13 | croisement OpenAPI
deny contains msg if {
    some e in input.api_endpoints
    not e.secured
    msg := sprintf("Endpoint %s %s : aucune sécurité déclarée dans OpenAPI [Spoofing]",
        [e.method, e.path])
}
"""


def generate_rego() -> str:
    parts = [HEADER]
    for field, stride, asvs, label in REQUIRED_CONTROLS:
        parts.append(RULE_TEMPLATE.format(
            field=field, stride=stride, asvs=asvs, label=label))
    parts.append(OPENAPI_RULE)
    return "".join(parts)