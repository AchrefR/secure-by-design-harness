from harness.parser import load_openapi

for e in load_openapi("examples/shop-vulnerable/openapi.yaml"):
    print(f"{e.method} {e.path} secured={e.secured}")