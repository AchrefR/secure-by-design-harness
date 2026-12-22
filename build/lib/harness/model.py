from dataclasses import dataclass, field


@dataclass
class Node:
    id: str
    type: str   # external | process | datastore
    zone: str   # internet | dmz | internal | data


@dataclass
class Flow:
    id: str
    source: str
    target: str
    source_zone: str
    target_zone: str
    protocol: str = ""
    auth: bool = False
    rate_limit: bool = False
    audit_log: bool = False
    endpoints: list = field(default_factory=list)

    @property
    def crosses_boundary(self) -> bool:
        return self.source_zone != self.target_zone


@dataclass
class Architecture:
    system: str
    nodes: dict = field(default_factory=dict)   # id -> Node
    flows: list = field(default_factory=list)   # liste de Flow
    api_endpoints: list = field(default_factory=list)  # liste de Endpoint
@dataclass
class Endpoint:
    path: str
    method: str
    secured: bool