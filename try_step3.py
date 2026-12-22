from harness.parser import load_yaml
from harness.stride import enumerate_threats
from harness.asvs_map import asvs_for, ASVS_VERSION

arch = load_yaml("examples/shop-vulnerable/architecture.yaml")
threats = enumerate_threats(arch)

print(f"ASVS version : {ASVS_VERSION}\n")
for t in threats:
    refs = ", ".join(f"{r['id']} ({r['level']})" for r in asvs_for(t.category))
    print(f"{t.flow_id} [{t.category}] -> {refs}")