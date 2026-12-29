"""The host graph as a DOT string (spec 09_viewer section 3.6 part 3). No Streamlit and no Graphviz package here.

One node per host and one edge per hop. Every text from the logs goes through ``quote`` (VW-16). The colours are fixed
and readable on a light and on a dark page, so the graph does not need to know the page's mode.
"""
from __future__ import annotations

import re
from typing import Iterable, Sequence

from .messages import protocol_name
from .results import TIERS, Result, Row, distinct, split

__all__ = ["quote", "path_dot", "paths_dot", "accounts", "SELECTED", "OTHER"]

SELECTED, OTHER = "#1f7ae0", "#7a7a7a"         # blue and grey; contrast above 4:1 on white and on Streamlit's dark page

# WHY so small: Streamlit's own style sets every text of a graph to about 9.6 units, whatever the DOT text says, and
# then stretches the graph to the page width. So letters get larger only when the whole graph is compact.
FONT = 10
_UNKNOWN_ID = "unknown"                        # host ids start with "host ", so no host can have this id
_BREAKS = re.compile(r"\r\n|[\x00-\x1f\x7f\x85\u2028\u2029]")


def quote(text: str) -> str:
    """A quoted DOT string: line breaks and control characters become a space, backslash and quote are escaped."""
    clean = _BREAKS.sub(" ", text).replace("\\", "\\\\").replace('"', '\\"')
    return f'"{clean}"'


def accounts(hop: Row) -> str:
    """The distinct accounts of a hop's logons."""
    return ", ".join(distinct(split(hop["member_accounts"])))


def _node_id(host: str) -> str:
    return quote(f"host {host}") if host else _UNKNOWN_ID


def _node(host: str, selected: bool) -> str:
    label, dashed = (quote(host), "") if host else ('"unknown source"', ", style=dashed")
    return f"  {_node_id(host)} [label={label}{dashed}, {_look(selected)}];"


def _look(selected: bool) -> str:
    """Colour and line width: the selected path in one colour and thicker, everything else grey."""
    colour, width = (SELECTED, 2) if selected else (OTHER, 0.8)
    return f'color="{colour}", fontcolor="{colour}", penwidth={width}'


def _edge(source: str, target: str, first: str, second: str, selected: bool) -> str:
    """An arrow with a label of two lines. The line break is the only escape that is not from ``quote``."""
    label = f'"{quote(first)[1:-1]}\\n{quote(second)[1:-1]}"'
    return f"  {_node_id(source)} -> {_node_id(target)} [label={label}, {_look(selected)}];"


def _dot(hops: Iterable[Row], selected: Sequence[Row], edges: Iterable[str]) -> str:
    """The graph text: every host of ``hops``, those of the selected path in its colour, and the edges."""
    chosen = {h for hop in selected for h in (hop["source_host"], hop["target_host"])}
    hosts = distinct(h for hop in hops for h in (hop["source_host"], hop["target_host"]))
    gap = 2.0 if len(hosts) < 3 else 0.15              # a graph of two hosts would else be stretched to giant letters
    return "\n".join(["digraph {", f'  graph [rankdir=LR, bgcolor="transparent", nodesep=0.2, ranksep={gap}, pad=0.05];',
                      f'  node [shape=box, fontname="sans-serif", fontsize={FONT}, width=0.9, height=0.5];',
                      f'  edge [fontname="sans-serif", fontsize={FONT}, arrowsize=0.7];',
                      *(_node(h, h in chosen) for h in hosts), *edges, "}"])


def _selected_edges(result: Result, hops: Sequence[Row]) -> list[str]:
    """An edge per hop of the selected path, numbered in the order of ``hop_ids``."""
    return [_edge(h["source_host"], h["target_host"], f"{n}. {protocol_name(h['protocol'])}",
                  f"{accounts(h)} · tier {result.tier(h['hop_id'])}", True) for n, h in enumerate(hops, start=1)]


def path_dot(result: Result, path: Row) -> str:
    """The selected path alone."""
    hops = result.path_hops(path)
    return _dot(hops, hops, _selected_edges(result, hops))


def paths_dot(result: Result, paths: Sequence[Row], selected: Row) -> str:
    """The selected path as in ``path_dot``, and the hops of the other paths in grey. Grey hops with the same source,
    target, protocol and account are one edge with a count; it names every tier its hops have. A hop is drawn once."""
    own = result.path_hops(selected)
    hops = {h["hop_id"]: h for h in [*own, *(h for p in paths for h in result.path_hops(p))]}
    groups: dict[tuple[str, str, str, str], list[str]] = {}
    for h in list(hops.values())[len(own):]:
        key = (h["source_host"], h["target_host"], h["protocol"], accounts(h))
        groups.setdefault(key, []).append(result.tier(h["hop_id"]))
    edges = []
    for (source, target, protocol, account), tiers in groups.items():
        count = f" · {len(tiers)} hops" if len(tiers) > 1 else ""
        names = "/".join(sorted(set(tiers), key=TIERS.index))
        edges.append(_edge(source, target, protocol_name(protocol), f"{account} · tier {names}{count}", False))
    return _dot(hops.values(), own, [*_selected_edges(result, own), *edges])
