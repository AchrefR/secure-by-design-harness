import argparse
import json
import os
import sys
from dataclasses import asdict
from .rego_compiler import generate_rego
from .parser import load_architecture, load_openapi
from .stride import enumerate_threats
from .asvs_map import asvs_for, ASVS_VERSION
from .spring_compiler import generate_spring
from .parser import load_yaml, load_openapi

def build_model(arch) -> dict:
    return {
        "system": arch.system,
        "nodes": [asdict(n) for n in arch.nodes.values()],
        "flows": [{**asdict(f), "crosses_boundary": f.crosses_boundary}
                  for f in arch.flows],
        "api_endpoints": [asdict(e) for e in arch.api_endpoints],
    }


def build_threats(threats) -> list:
    return [{**asdict(t), "asvs": asvs_for(t.category)} for t in threats]


def cmd_compile(args) -> int:
    arch = load_architecture(args.architecture)
    if args.openapi:
        arch.api_endpoints = load_openapi(args.openapi)
    threats = enumerate_threats(arch)

    os.makedirs(args.out, exist_ok=True)
    model_path = os.path.join(args.out, "model.json")
    threats_path = os.path.join(args.out, "threats.json")

    with open(model_path, "w", encoding="utf-8") as f:
        json.dump(build_model(arch), f, indent=2, ensure_ascii=False)
    with open(threats_path, "w", encoding="utf-8") as f:
        json.dump({"asvs_version": ASVS_VERSION,
                   "threats": build_threats(threats)},
                  f, indent=2, ensure_ascii=False)

    rego_path = os.path.join(args.out, "policies.rego")
    with open(rego_path, "w", encoding="utf-8") as f:
        f.write(generate_rego())

    java_path = os.path.join(args.out, "SecurityAssertionsTest.java")
    with open(java_path, "w", encoding="utf-8") as f:
        f.write(generate_spring(arch))

    print(f"Écrit : {model_path}")
    print(f"Écrit : {threats_path}")
    print(f"Écrit : {rego_path}")
    print(f"Écrit : {java_path}")
    return 0

def cmd_analyze(args) -> int:
    arch = load_architecture(args.architecture)
    if args.openapi:
        arch.api_endpoints = load_openapi(args.openapi)
    threats = enumerate_threats(arch)
    blocking = [t for t in threats if t.blocking]

    for t in threats:
        marque = "FAIL" if t.blocking else "info"
        refs = ", ".join(r["id"] for r in asvs_for(t.category))
        print(f"[{marque}] {t.flow_id} ({t.boundary}) {t.category}: "
              f"{t.reason} -> ASVS {refs}")

    print(f"\n{len(blocking)} violation(s) bloquante(s).")
    return 1 if blocking else 0


def main():
    parser = argparse.ArgumentParser(prog="harness")
    sub = parser.add_subparsers(dest="command", required=True)

    p_compile = sub.add_parser("compile", help="exporte model.json, threats.json, Rego et Java")
    p_compile.add_argument("architecture")
    p_compile.add_argument("--openapi", help="fichier OpenAPI (optionnel)")
    p_compile.add_argument("--out", default="generated")
    p_compile.set_defaults(func=cmd_compile)

    p_analyze = sub.add_parser("analyze", help="affiche les menaces, code 1 si violation")
    p_analyze.add_argument("architecture")
    p_analyze.add_argument("--openapi", help="fichier OpenAPI (optionnel)")
    p_analyze.set_defaults(func=cmd_analyze)

    p_serve = sub.add_parser("serve", help="lance le serveur MCP")
    p_serve.set_defaults(func=cmd_serve)
    args = parser.parse_args()
    sys.exit(args.func(args))

def cmd_serve(args) -> int:
    from .mcp_server import run
    run()
    return 0