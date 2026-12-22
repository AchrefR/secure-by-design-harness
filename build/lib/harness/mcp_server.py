from fastmcp import FastMCP

from . import service

mcp = FastMCP("secure-by-design-harness")


@mcp.tool
def parse_architecture(architecture: str, openapi: str | None = None) -> dict:
    """Parse un descripteur d'architecture (YAML ou Mermaid) et un OpenAPI
    optionnel. Retourne nodes, flows, crosses_boundary et api_endpoints."""
    return service.parse(architecture, openapi)


@mcp.tool
def enumerate_stride_threats(architecture: str, openapi: str | None = None) -> dict:
    """Énumère les menaces STRIDE des flux qui traversent une frontière de
    confiance, avec les exigences ASVS associées."""
    return service.threats(architecture, openapi)


@mcp.tool
def compile_policies(architecture: str, openapi: str | None = None) -> dict:
    """Compile les politiques OPA Rego et les assertions Spring Security."""
    return service.policies(architecture, openapi)


def run():
    mcp.run()