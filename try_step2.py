from harness.parser import load_yaml
from harness.stride import enumerate_threats

arch = load_yaml("examples/shop-vulnerable/architecture.yaml")
threats = enumerate_threats(arch)

for t in threats:
    marque = "BLOQUANT" if t.blocking else "info"
    print(f"[{marque}] {t.flow_id} ({t.boundary}) : {t.category} - {t.reason}")

print(f"\nTotal : {len(threats)} menaces")