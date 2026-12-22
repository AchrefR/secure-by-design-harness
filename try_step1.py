from harness.parser import load_yaml

arch = load_yaml("examples/shop-vulnerable/architecture.yaml")
print("Système :", arch.system)
for f in arch.flows:
    print(f"{f.id}: {f.source_zone} -> {f.target_zone} | "
          f"frontière={f.crosses_boundary} auth={f.auth} "
          f"rate_limit={f.rate_limit} audit={f.audit_log}")