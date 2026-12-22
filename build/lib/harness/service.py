from dataclasses import asdict

from .parser import load_architecture, load_openapi
from .stride import enumerate_threats
from .asvs_map import asvs_for, ASVS_VERSION
from .rego_compiler import generate_rego
from .spring_compiler import generate_spring


def _load(architecture: str, openapi: str | None = None):
    arch = load_architecture(architecture)
    if openapi:
        arch.api_endpoints = load_openapi(openapi)
    return arch


def parse(architecture: str, openapi: str | None = None) -> dict:
    arch = _load(architecture, openapi)
    return {
        "system": arch.system,
        "nodes": [asdict(n) for n in arch.nodes.values()],
        "flows": [{**asdict(f), "crosses_boundary": f.crosses_boundary}
                  for f in arch.flows],
        "api_endpoints": [asdict(e) for e in arch.api_endpoints],
    }


def threats(architecture: str, openapi: str | None = None) -> dict:
    arch = _load(architecture, openapi)
    return {
        "asvs_version": ASVS_VERSION,
        "threats": [{**asdict(t), "asvs": asvs_for(t.category)}
                    for t in enumerate_threats(arch)],
    }


def policies(architecture: str, openapi: str | None = None) -> dict:
    arch = _load(architecture, openapi)
    return {"rego": generate_rego(), "spring_test": generate_spring(arch)}