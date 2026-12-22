# Table STRIDE -> exigences ASVS (version 4.0.3).
# A VERIFIER dans le document officiel avant le rapport final.
ASVS_VERSION = "4.0.3"

ASVS_MAP = {
    "Spoofing": [
        {"id": "V2.1.1", "level": "L1", "title": "Politique de mots de passe et authentification des utilisateurs"},
        {"id": "V3.1.1", "level": "L1", "title": "Gestion de session"},
    ],
    "Tampering": [
        {"id": "V9.1.1", "level": "L1", "title": "Communications chiffrées (TLS)"},
        {"id": "V5.1.3", "level": "L1", "title": "Validation des entrées"},
    ],
    "Repudiation": [
        {"id": "V7.1.1", "level": "L2", "title": "Journalisation des événements de sécurité"},
        {"id": "V7.2.1", "level": "L2", "title": "Journalisation des décisions d'authentification"},
    ],
    "Information disclosure": [
        {"id": "V9.1.1", "level": "L1", "title": "Communications chiffrées (TLS)"},
        {"id": "V8.3.4", "level": "L2", "title": "Protection des données sensibles"},
    ],
    "Denial of service": [
        {"id": "V11.1.4", "level": "L2", "title": "Limitation du débit et protection contre l'abus"},
    ],
    "Elevation of privilege": [
        {"id": "V4.1.1", "level": "L1", "title": "Contrôle d'accès appliqué côté serveur"},
        {"id": "V4.1.3", "level": "L1", "title": "Principe du moindre privilège"},
    ],
}


def asvs_for(category: str) -> list:
    return ASVS_MAP.get(category, [])