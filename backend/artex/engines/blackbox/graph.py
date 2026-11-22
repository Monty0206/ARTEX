"""Application intelligence graph with explicit provenance.

Nodes: page | bundle | endpoint | auth | response. Edges: references | calls |
guards | returns. Every node/edge carries a provenance level so the report never
overstates what was actually observed vs inferred.
"""
from __future__ import annotations

from dataclasses import dataclass, field

# Provenance levels (strongest -> weakest).
DIRECTLY_OBSERVED = "directly_observed"      # ARTEX fetched it and saw the response
RUNTIME_VERIFIED = "runtime_verified"        # access-control validated with a persona
SOURCE_CONFIRMED = "source_confirmed"        # confirmed from authorized source (not black-box)
INFERRED = "inferred"                        # derived from a JS string / doc, not yet fetched
UNKNOWN = "unknown"

_RANK = {DIRECTLY_OBSERVED: 4, RUNTIME_VERIFIED: 5, SOURCE_CONFIRMED: 3, INFERRED: 1, UNKNOWN: 0}


@dataclass
class Node:
    id: str
    kind: str                      # page|bundle|endpoint|auth|response
    label: str
    provenance: str = UNKNOWN
    attrs: dict = field(default_factory=dict)

    def raise_provenance(self, level: str):
        if _RANK.get(level, 0) > _RANK.get(self.provenance, 0):
            self.provenance = level


@dataclass
class Edge:
    src: str
    dst: str
    kind: str                      # references|calls|guards|returns
    provenance: str = INFERRED


class AppGraph:
    def __init__(self):
        self.nodes: dict[str, Node] = {}
        self.edges: list[Edge] = []

    def node(self, node_id: str, kind: str, label: str, provenance: str = UNKNOWN,
             **attrs) -> Node:
        n = self.nodes.get(node_id)
        if n is None:
            n = Node(id=node_id, kind=kind, label=label, provenance=provenance, attrs=dict(attrs))
            self.nodes[node_id] = n
        else:
            n.raise_provenance(provenance)
            n.attrs.update({k: v for k, v in attrs.items() if v is not None})
        return n

    def edge(self, src: str, dst: str, kind: str, provenance: str = INFERRED):
        self.edges.append(Edge(src=src, dst=dst, kind=kind, provenance=provenance))

    def by_kind(self, kind: str) -> list[Node]:
        return [n for n in self.nodes.values() if n.kind == kind]

    def to_dict(self) -> dict:
        return {
            "nodes": [{"id": n.id, "kind": n.kind, "label": n.label,
                       "provenance": n.provenance, "attrs": n.attrs} for n in self.nodes.values()],
            "edges": [{"src": e.src, "dst": e.dst, "kind": e.kind,
                       "provenance": e.provenance} for e in self.edges],
            "provenance_counts": self.provenance_counts(),
        }

    def provenance_counts(self) -> dict:
        counts: dict = {}
        for n in self.nodes.values():
            counts[n.provenance] = counts.get(n.provenance, 0) + 1
        return counts
