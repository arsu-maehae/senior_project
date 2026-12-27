"""The host graph as a DOT string (spec 09_viewer section 3.6 part 3). No Streamlit and no Graphviz package here.

One node per host and one edge per hop. Every text from the logs goes through ``quote`` (VW-16).
"""
from __future__ import annotations

import re
from typing import Iterable, Sequence

from .results import TIERS, Result, Row, distinct, split

__all__ = ["quote", "path_dot", "paths_dot", "accounts"]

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


def _dot(hops: Iterable[Row], edges: Iterable[tuple[str, str, str]]) -> str:
    """The graph text; ``edges`` = (source host, target host, label)."""
    hosts = distinct(h for hop in hops for h in (hop["source_host"], hop["target_host"]))
    lines = ["digraph {", "  rankdir=LR;", "  node [shape=box];"]
    lines += [f"  {_node_id(h)} [label={quote(h)}];" if h else f'  {_UNKNOWN_ID} [label="unknown source", style=dashed];'
              for h in hosts]
    lines += [f"  {_node_id(a)} -> {_node_id(b)} [label={quote(label)}];" for a, b, label in edges]
    return "\n".join([*lines, "}"])


def path_dot(result: Result, path: Row) -> str:
    """One path: an edge per hop, numbered in the order of ``hop_ids``."""
    hops = result.path_hops(path)
    return _dot(hops, [(h["source_host"], h["target_host"],
                        f"{n}. {h['protocol']} · {accounts(h)} · tier {result.tier(h['hop_id'])}")
                       for n, h in enumerate(hops, start=1)])


def paths_dot(result: Result, paths: Sequence[Row]) -> str:
    """Several paths: hops with the same source, target, protocol and account are one edge with a count. A hop that
    is in two paths counts once. The edge names every tier its hops have."""
    hops = list({h["hop_id"]: h for p in paths for h in result.path_hops(p)}.values())
    groups: dict[tuple[str, str, str, str], list[str]] = {}
    for h in hops:
        key = (h["source_host"], h["target_host"], h["protocol"], accounts(h))
        groups.setdefault(key, []).append(result.tier(h["hop_id"]))
    edges = []
    for (source, target, protocol, account), tiers in groups.items():
        count = f" · {len(tiers)} hops" if len(tiers) > 1 else ""
        names = "/".join(sorted(set(tiers), key=TIERS.index))
        edges.append((source, target, f"{protocol} · {account} · tier {names}{count}"))
    return _dot(hops, edges)
