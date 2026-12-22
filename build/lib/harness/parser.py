import yaml
import re
from .model import Node, Flow, Architecture
from .model import Node, Flow, Architecture, Endpoint

def load_yaml(path: str) -> Architecture:
    with open(path, encoding="utf-8") as f:
        data = yaml.safe_load(f)

    nodes = {n["id"]: Node(n["id"], n["type"], n["zone"]) for n in data["nodes"]}

    flows = []
    for fl in data["flows"]:
        src = nodes[fl["from"]]
        dst = nodes[fl["to"]]
        flows.append(Flow(
            id=fl["id"],
            source=src.id,
            target=dst.id,
            source_zone=src.zone,
            target_zone=dst.zone,
            protocol=fl.get("protocol", ""),
            auth=bool(fl.get("auth", False)),
            rate_limit=bool(fl.get("rate_limit", False)),
            audit_log=bool(fl.get("audit_log", False)),
            endpoints=list(fl.get("endpoints", [])),
        ))

    return Architecture(system=data["system"], nodes=nodes, flows=flows)
HTTP_METHODS = {"get", "post", "put", "patch", "delete"}


def load_openapi(path: str) -> list:
    with open(path, encoding="utf-8") as f:
        spec = yaml.safe_load(f)

    global_security = spec.get("security", [])
    endpoints = []
    for p, item in spec.get("paths", {}).items():
        for method, op in item.items():
            if method.lower() not in HTTP_METHODS:
                continue
            # security au niveau de l'opération, sinon global.
            # Une liste vide [] signifie "aucune sécurité".
            sec = op.get("security", global_security)
            endpoints.append(Endpoint(p, method.upper(), bool(sec)))
    return endpoints

def load_mermaid(path: str) -> Architecture:
    zone = None
    nodes = {}
    edges = []

    with open(path, encoding="utf-8") as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith(("flowchart", "graph", "%%")):
                continue
            m = re.match(r"subgraph\s+(\w+)", line)
            if m:
                zone = m.group(1)
                continue
            if line == "end":
                zone = None
                continue
            # flèche : a -->|"étiquette"| b
            m = re.match(r'(\w+)\s*-->\s*\|"?([^"|]*)"?\|\s*(\w+)', line)
            if m:
                edges.append((m.group(1), m.group(2).split(), m.group(3)))
                continue
            # nœud : id[label] ou id[(label)]
            m = re.match(r"(\w+)\s*[\[\(]", line)
            if m and zone:
                kind = "datastore" if "[(" in line else "process"
                nodes[m.group(1)] = Node(m.group(1), kind, zone)

    flows = []
    for src, words, dst in edges:
        flow_id, protocol, *flags = words
        flows.append(Flow(
            id=flow_id,
            source=src,
            target=dst,
            source_zone=nodes[src].zone,
            target_zone=nodes[dst].zone,
            protocol=protocol,
            auth="auth" in flags,
            rate_limit="rate_limit" in flags,
            audit_log="audit_log" in flags,
        ))

    return Architecture(system="mermaid", nodes=nodes, flows=flows)

def load_architecture(path: str) -> Architecture:
    if path.endswith((".mmd", ".mermaid")):
        return load_mermaid(path)
    return load_yaml(path)