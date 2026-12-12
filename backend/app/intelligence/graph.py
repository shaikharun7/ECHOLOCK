from collections import defaultdict


def _update_span(record: dict, ts: str | None) -> None:
    if not ts:
        return
    if record["first_seen_utc"] is None or ts < record["first_seen_utc"]:
        record["first_seen_utc"] = ts
    if record["last_seen_utc"] is None or ts > record["last_seen_utc"]:
        record["last_seen_utc"] = ts


def build_chronological_graph(events: list[dict]) -> dict:
    """Build a chronological co-occurrence graph across user, host, source, and IP entities."""
    nodes: dict[str, dict] = {}
    edge_data: dict[tuple[str, str], dict] = defaultdict(
        lambda: {"event_ids": set(), "first_seen_utc": None, "last_seen_utc": None}
    )

    for ev in events:
        ts = ev.get("timestamp_utc")
        entities: list[tuple[str, str]] = []

        if ev.get("username"):
            entities.append(("user", ev["username"]))
        if ev.get("host"):
            entities.append(("host", ev["host"]))
        if ev.get("ip_address"):
            entities.append(("ip", ev["ip_address"]))
        if ev.get("source"):
            entities.append(("source", ev["source"]))

        for etype, label in entities:
            nid = f"{etype}:{label}"
            if nid not in nodes:
                nodes[nid] = {
                    "id": nid,
                    "type": etype,
                    "label": label,
                    "event_count": 0,
                    "first_seen_utc": None,
                    "last_seen_utc": None,
                }
            nodes[nid]["event_count"] += 1
            _update_span(nodes[nid], ts)

        for i in range(len(entities)):
            for j in range(i + 1, len(entities)):
                a = f"{entities[i][0]}:{entities[i][1]}"
                b = f"{entities[j][0]}:{entities[j][1]}"
                pair = tuple(sorted([a, b]))
                edge_data[pair]["event_ids"].add(ev["id"])
                _update_span(edge_data[pair], ts)

    edges = [
        {
            "source": pair[0],
            "target": pair[1],
            "weight": len(meta["event_ids"]),
            "event_ids": sorted(meta["event_ids"]),
            "first_seen_utc": meta["first_seen_utc"],
            "last_seen_utc": meta["last_seen_utc"],
            "disclaimer": "Co-occurrence in the same event record; does not prove causation.",
        }
        for pair, meta in edge_data.items()
    ]

    edges.sort(key=lambda e: (e["first_seen_utc"] is None, e["first_seen_utc"] or ""))

    return {
        "node_count": len(nodes),
        "edge_count": len(edges),
        "nodes": list(nodes.values()),
        "edges": edges,
    }
