package harness

import rego.v1

# Fichier GENERE par `python -m harness compile`. Ne pas modifier à la main.
# Règle : tout flux qui traverse une frontière de confiance doit avoir
# authentification, limitation de débit et journalisation d'audit.

# STRIDE: Spoofing | ASVS (à vérifier): V2/V4
deny contains msg if {
    some f in input.flows
    f.crosses_boundary
    not f.auth
    msg := sprintf("Flux %s (%s -> %s) : frontière sans authentification [Spoofing]",
        [f.id, f.source_zone, f.target_zone])
}

# STRIDE: Denial of service | ASVS (à vérifier): V11.1.4
deny contains msg if {
    some f in input.flows
    f.crosses_boundary
    not f.rate_limit
    msg := sprintf("Flux %s (%s -> %s) : frontière sans limitation de débit [Denial of service]",
        [f.id, f.source_zone, f.target_zone])
}

# STRIDE: Repudiation | ASVS (à vérifier): V7.2.1
deny contains msg if {
    some f in input.flows
    f.crosses_boundary
    not f.audit_log
    msg := sprintf("Flux %s (%s -> %s) : frontière sans journalisation d'audit [Repudiation]",
        [f.id, f.source_zone, f.target_zone])
}

# STRIDE: Spoofing | ASVS (à vérifier): V4/V13 | croisement OpenAPI
deny contains msg if {
    some e in input.api_endpoints
    not e.secured
    msg := sprintf("Endpoint %s %s : aucune sécurité déclarée dans OpenAPI [Spoofing]",
        [e.method, e.path])
}
