/* ECHOLOCK v2 — Detailed Verified Entity Co-occurrence Network Graph (100% Offline HTML5 Canvas) */

import { navigateTo } from "../../actions.js";
import { state } from "../../state.js";
import { esc, formatUtcShort, icon } from "../../utils/format.js";
import { openContextDrawer } from "../drawer.js";

const PAGE_SIZE = 200;
const DENSE_THRESHOLD = 180;

const ENTITY_TYPES = [
  { key: "source", label: "source:", laneTitle: "EVIDENCE SOURCES", laneOrder: 0, color: "#10b981", glow: "rgba(16, 185, 129, 0.30)" },
  { key: "host", label: "host:", laneTitle: "HOSTS / LOCATIONS", laneOrder: 1, color: "#94a3b8", glow: "rgba(148, 163, 184, 0.28)" },
  { key: "user", label: "user:", laneTitle: "USERS / ACTORS", laneOrder: 2, color: "#60a5fa", glow: "rgba(96, 165, 250, 0.32)" },
  { key: "ip", label: "ip:", laneTitle: "IPs / PROCESSES", laneOrder: 3, color: "#f59e0b", glow: "rgba(245, 158, 11, 0.30)" },
  { key: "process", label: "process:", laneTitle: "IPs / PROCESSES", laneOrder: 3, color: "#f87171", glow: "rgba(248, 113, 113, 0.28)" },
];

const LEGEND_ORDER = ["user", "host", "source", "ip", "process"];
const TYPE_STYLE_MAP = new Map(ENTITY_TYPES.map((t) => [t.key, t]));
const DEFAULT_STYLE = { key: "other", label: "other", laneTitle: "OTHER ENTITIES", laneOrder: 3, color: "#7e8591", glow: "rgba(126, 133, 145, 0.25)" };

let activeController = null;

export function destroyGraphController() {
  if (activeController) {
    activeController.destroy();
    activeController = null;
  }
}

function getEntityPrefix(id, fallbackType = "") {
  const str = String(id || "");
  const colonIdx = str.indexOf(":");
  if (colonIdx > 0) return str.slice(0, colonIdx).toLowerCase();
  return String(fallbackType || "other").toLowerCase();
}

function getEntityLabel(id, fallbackLabel = "") {
  if (fallbackLabel) return fallbackLabel;
  const str = String(id || "");
  const colonIdx = str.indexOf(":");
  return colonIdx > 0 ? str.slice(colonIdx + 1) : str;
}

function getEntityStyle(prefix) {
  return TYPE_STYLE_MAP.get(prefix) || DEFAULT_STYLE;
}

function updateFirstSeen(current, candidate) {
  if (!candidate) return current;
  if (!current || candidate < current) return candidate;
  return current;
}

function updateLastSeen(current, candidate) {
  if (!candidate) return current;
  if (!current || candidate > current) return candidate;
  return current;
}

/**
 * Extract structured key:value hints (e.g. Accused Rank, Suspect Role, Offense Sections, Evidence Item, Anomaly_Type)
 * directly from the verified event message without inventing external data.
 */
function extractMsgFields(msg) {
  const fields = {};
  const parts = String(msg || "").split("|");
  for (const part of parts) {
    const idx = part.indexOf(":");
    if (idx > 0 && idx < 32) {
      const k = part.slice(0, idx).trim();
      const v = part.slice(idx + 1).trim();
      if (k && v) fields[k.toLowerCase()] = v;
    }
  }
  return fields;
}

function summarizeMessageSnippet(msg, maxLen = 130) {
  const clean = String(msg || "").replace(/\s+/g, " ").trim();
  if (!clean) return "";
  return clean.length > maxLen ? `${clean.slice(0, maxLen - 1)}…` : clean;
}

function formatEventCiteList(ids) {
  if (!ids || !ids.length) return "verified record(s)";
  if (ids.length === 1) return `[Event #${ids[0]}]`;
  if (ids.length <= 3) return ids.map((id) => `[Event #${id}]`).join(", ");
  return `[Event #${ids[0]}]–[Event #${ids[ids.length - 1]}] (${ids.length} records)`;
}

/**
 * Produce ONE specific, verified explanation of why Entity A and Entity B are connected,
 * derived strictly from the matching case events in state.timeline.
 */
function buildEdgeSpecificReason(edge, eventById, findingsByEventId) {
  const matchedEvents = (edge.eventIds || []).map((id) => eventById.get(id)).filter(Boolean);
  if (!matchedEvents.length) {
    return `Co-occurred in ${edge.sharedCount} verified case record(s) (${formatEventCiteList(edge.eventIds)}, first seen ${formatUtcShort(edge.firstSeen)}).`;
  }

  const actions = [...new Set(matchedEvents.map((e) => e.action).filter(Boolean))];
  const actionLabel = actions.length === 1 ? actions[0] : actions.slice(0, 2).join(" / ") || "event";
  const citeLabel = formatEventCiteList(matchedEvents.map((e) => e.id));

  if (matchedEvents.length === 1) {
    const ev = matchedEvents[0];
    const fields = extractMsgFields(ev.message);
    const rank = fields["accused rank"] ? ` (Rank ${fields["accused rank"]})` : "";
    const role = fields["suspect role"];
    const offenses = fields["offense sections"];
    const evItem = fields["evidence item"];
    const anomaly = fields["anomaly_type"];
    const ts = ev.timestamp_utc ? ` at ${formatUtcShort(ev.timestamp_utc)}` : "";

    if (role) {
      return `Connected in ${citeLabel} (${actionLabel}${ts}): ${ev.username || getEntityLabel(edge.source)} ${rank.trim()} is linked to ${ev.host || getEntityLabel(edge.target)} under ${ev.source || "case records"} — Role: ${role}${offenses ? ` (${offenses})` : ""}.`.replace(/\s+/g, " ");
    }
    if (evItem) {
      return `Connected in ${citeLabel} (${actionLabel}${ts}): ${evItem} recorded at ${ev.host || getEntityLabel(edge.target)} under ${ev.source || "case records"} — ${summarizeMessageSnippet(ev.message, 110)}.`;
    }
    if (anomaly) {
      return `Connected in ${citeLabel} (${actionLabel}${ts}): ${ev.source || "Activity"} linked ${edge.source} and ${edge.target} with indicator "${anomaly}".`;
    }
    const mitreHits = findingsByEventId.get(ev.id) || [];
    const mitreNote = mitreHits.length ? ` [Flagged: ${mitreHits.map((f) => `${f.rule_id} ${f.mitre_id}`).join(", ")}]` : "";
    return `Connected in ${citeLabel} (${actionLabel}${ts}): "${summarizeMessageSnippet(ev.message, 130)}"${mitreNote}.`;
  }

  // Multiple shared events between Entity A and Entity B
  const uniqueUsers = [...new Set(matchedEvents.map((e) => e.username).filter(Boolean))];
  const uniqueHosts = [...new Set(matchedEvents.map((e) => e.host).filter(Boolean))];
  const uniqueSources = [...new Set(matchedEvents.map((e) => e.source).filter(Boolean))];
  const tsNote = edge.firstSeen ? ` starting ${formatUtcShort(edge.firstSeen)}` : "";

  if (uniqueUsers.length > 1) {
    const preview = uniqueUsers.slice(0, 3).join(", ");
    const more = uniqueUsers.length > 3 ? ` and ${uniqueUsers.length - 3} more` : "";
    return `Connected across ${matchedEvents.length} verified ${actionLabel} records (${citeLabel}${tsNote}) linking ${getEntityLabel(edge.source)} and ${getEntityLabel(edge.target)} across actors ${preview}${more}.`;
  }

  if (uniqueHosts.length > 1) {
    const preview = uniqueHosts.slice(0, 3).join(", ");
    const more = uniqueHosts.length > 3 ? ` and ${uniqueHosts.length - 3} more` : "";
    return `Connected across ${matchedEvents.length} verified ${actionLabel} records (${citeLabel}${tsNote}) involving ${preview}${more}.`;
  }

  const firstMsg = summarizeMessageSnippet(matchedEvents[0].message, 95);
  return `Connected across ${matchedEvents.length} verified ${actionLabel} records (${citeLabel}${tsNote}) under ${uniqueSources[0] || "case log"} — e.g. "${firstMsg}".`;
}

/**
 * Produce ONE specific verified summary for a selected node from its real events.
 */
function buildNodeSpecificSummary(node, eventById) {
  const matched = node.sortedEventIds.map((id) => eventById.get(id)).filter(Boolean);
  if (!matched.length) {
    return `Appears as a ${node.prefix} entity across ${node.eventCount} verified event record(s)${node.firstSeen ? ` (first seen ${formatUtcShort(node.firstSeen)})` : ""}.`;
  }
  const actions = [...new Set(matched.map((e) => e.action).filter(Boolean))];
  const first = matched[0];
  const fields = extractMsgFields(first.message);
  if (matched.length === 1 && fields["suspect role"]) {
    const rank = fields["accused rank"] ? `Rank ${fields["accused rank"]} — ` : "";
    return `Verified ${first.action || "case"} entity in [Event #${first.id}]: ${rank}${fields["suspect role"]}${fields["offense sections"] ? ` (${fields["offense sections"]})` : ""}.`;
  }
  return `Linked to ${node.degree} connected entit${node.degree === 1 ? "y" : "ies"} across ${matched.length} shared ${actions.slice(0, 2).join(" / ") || "case"} record(s) (first seen ${formatUtcShort(node.firstSeen)}).`;
}

function buildFullModel(rawGraph, timelineRows, findingsRows) {
  const rawNodes = rawGraph?.nodes || [];
  const rawEdges = rawGraph?.edges || [];
  const eventById = new Map((timelineRows || []).map((ev) => [ev.id, ev]));
  const findingsByEventId = new Map();
  for (const f of findingsRows || []) {
    if (!findingsByEventId.has(f.event_id)) findingsByEventId.set(f.event_id, []);
    findingsByEventId.get(f.event_id).push(f);
  }

  const nodeMap = new Map();

  for (const n of rawNodes) {
    const prefix = getEntityPrefix(n.id, n.type);
    const style = getEntityStyle(prefix);
    nodeMap.set(n.id, {
      id: n.id,
      prefix,
      laneOrder: style.laneOrder,
      label: getEntityLabel(n.id, n.label),
      eventCount: Number(n.event_count || 0),
      firstSeen: n.first_seen_utc || null,
      lastSeen: n.last_seen_utc || null,
      degree: 0,
      neighbors: new Set(),
      incidentEdges: [],
      eventIds: new Set(),
      hasMitreAlert: false,
      x: 0,
      y: 0,
      vx: 0,
      vy: 0,
      fx: null,
      fy: null,
      r: 8,
    });
  }

  const edges = [];
  for (const e of rawEdges) {
    const srcId = e.source;
    const tgtId = e.target;
    if (!srcId || !tgtId) continue;

    for (const endId of [srcId, tgtId]) {
      if (!nodeMap.has(endId)) {
        const prefix = getEntityPrefix(endId);
        const style = getEntityStyle(prefix);
        nodeMap.set(endId, {
          id: endId,
          prefix,
          laneOrder: style.laneOrder,
          label: getEntityLabel(endId),
          eventCount: Number(e.weight || (e.event_ids || []).length || 1),
          firstSeen: e.first_seen_utc || null,
          lastSeen: e.last_seen_utc || null,
          degree: 0,
          neighbors: new Set(),
          incidentEdges: [],
          eventIds: new Set(),
          hasMitreAlert: false,
          x: 0,
          y: 0,
          vx: 0,
          vy: 0,
          fx: null,
          fy: null,
          r: 8,
        });
      }
    }

    const srcNode = nodeMap.get(srcId);
    const tgtNode = nodeMap.get(tgtId);
    const eventIds = Array.isArray(e.event_ids) ? [...e.event_ids] : [];
    const sharedCount = eventIds.length || Number(e.weight || 1);

    srcNode.neighbors.add(tgtId);
    tgtNode.neighbors.add(srcId);
    let edgeHasAlert = false;
    for (const eid of eventIds) {
      srcNode.eventIds.add(eid);
      tgtNode.eventIds.add(eid);
      if (findingsByEventId.has(eid)) edgeHasAlert = true;
    }
    if (edgeHasAlert) {
      srcNode.hasMitreAlert = true;
      tgtNode.hasMitreAlert = true;
    }

    srcNode.firstSeen = updateFirstSeen(srcNode.firstSeen, e.first_seen_utc);
    srcNode.lastSeen = updateLastSeen(srcNode.lastSeen, e.last_seen_utc);
    tgtNode.firstSeen = updateFirstSeen(tgtNode.firstSeen, e.first_seen_utc);
    tgtNode.lastSeen = updateLastSeen(tgtNode.lastSeen, e.last_seen_utc);

    const edgeObj = {
      key: `${srcId}__${tgtId}`,
      source: srcId,
      target: tgtId,
      sourceNode: srcNode,
      targetNode: tgtNode,
      sharedCount,
      eventIds,
      firstSeen: e.first_seen_utc || null,
      lastSeen: e.last_seen_utc || null,
      hasMitreAlert: edgeHasAlert,
      lineWidth: 1.2 + Math.min(6.3, Math.log2(Math.max(1, sharedCount)) * 1.4),
      reason: "",
    };
    edgeObj.reason = buildEdgeSpecificReason(edgeObj, eventById, findingsByEventId);

    srcNode.incidentEdges.push(edgeObj);
    tgtNode.incidentEdges.push(edgeObj);
    edges.push(edgeObj);
  }

  const nodes = [...nodeMap.values()];
  for (const n of nodes) {
    n.degree = n.neighbors.size;
    n.r = 7.5 + Math.min(16, Math.sqrt(n.degree) * 3.8);
    n.sortedEventIds = [...n.eventIds].sort((a, b) => a - b);
    n.summaryReason = buildNodeSpecificSummary(n, eventById);
  }

  return { nodes, nodeMap, edges, eventById, findingsByEventId };
}

function selectVisibleSubgraph(fullModel, filterRaw, hubLimit) {
  const q = (filterRaw || "").trim().toLowerCase();
  const isDense = fullModel.nodes.length > DENSE_THRESHOLD;

  if (q) {
    const directNodes = [];
    for (const n of fullModel.nodes) {
      if (`${n.id} ${n.label}`.toLowerCase().includes(q)) {
        directNodes.push(n);
      }
    }
    directNodes.sort((a, b) => b.degree - a.degree || b.eventCount - a.eventCount);

    const cap = isDense ? 160 : fullModel.nodes.length;
    const keptMap = new Map();
    for (const n of directNodes.slice(0, cap)) {
      keptMap.set(n.id, n);
    }

    const activeEdges = [];
    for (const e of fullModel.edges) {
      if (keptMap.has(e.source) || keptMap.has(e.target)) {
        if (keptMap.size < 220 || (keptMap.has(e.source) && keptMap.has(e.target))) {
          keptMap.set(e.source, e.sourceNode);
          keptMap.set(e.target, e.targetNode);
          activeEdges.push(e);
        }
      }
    }

    const directIds = new Set(directNodes.map((n) => n.id));
    return {
      nodes: [...keptMap.values()],
      edges: activeEdges,
      directIds,
      filtered: true,
      truncatedDense: isDense && directNodes.length > cap,
    };
  }

  if (!isDense || hubLimit === 0) {
    return {
      nodes: fullModel.nodes,
      edges: fullModel.edges,
      directIds: null,
      filtered: false,
      truncatedDense: false,
    };
  }

  const buckets = new Map([[0, []], [1, []], [2, []], [3, []]]);
  for (const n of fullModel.nodes) {
    buckets.get(n.laneOrder)?.push(n);
  }
  for (const arr of buckets.values()) {
    arr.sort((a, b) => b.degree - a.degree || b.eventCount - a.eventCount);
  }

  const perLaneTarget = Math.max(12, Math.floor(hubLimit / 4));
  const selectedIds = new Set();
  const remainder = [];

  for (const [lane, arr] of buckets.entries()) {
    const take = lane <= 1 ? Math.min(arr.length, Math.max(perLaneTarget, 36)) : Math.min(arr.length, perLaneTarget);
    for (let i = 0; i < arr.length; i++) {
      if (i < take) selectedIds.add(arr[i].id);
      else remainder.push(arr[i]);
    }
  }

  remainder.sort((a, b) => b.degree - a.degree || b.eventCount - a.eventCount);
  for (const n of remainder) {
    if (selectedIds.size >= hubLimit) break;
    selectedIds.add(n.id);
  }

  if (state.graphSelectedItem?.kind === "node" && fullModel.nodeMap.has(state.graphSelectedItem.id)) {
    selectedIds.add(state.graphSelectedItem.id);
  } else if (state.graphSelectedItem?.kind === "edge") {
    selectedIds.add(state.graphSelectedItem.source);
    selectedIds.add(state.graphSelectedItem.target);
  }

  const nodes = fullModel.nodes.filter((n) => selectedIds.has(n.id));
  const edges = fullModel.edges.filter((e) => selectedIds.has(e.source) && selectedIds.has(e.target));

  return {
    nodes,
    edges,
    directIds: null,
    filtered: false,
    truncatedDense: nodes.length < fullModel.nodes.length,
  };
}

function applyLogicalStructureLayout(nodes, edges) {
  const laneBuckets = new Map();
  for (const n of nodes) {
    if (!laneBuckets.has(n.laneOrder)) laneBuckets.set(n.laneOrder, []);
    laneBuckets.get(n.laneOrder).push(n);
  }

  const activeLanes = [...laneBuckets.keys()].sort((a, b) => a - b);
  if (!activeLanes.length) return [];

  for (const lane of activeLanes) {
    laneBuckets.get(lane).sort((a, b) => b.degree - a.degree || b.eventCount - a.eventCount || a.label.localeCompare(b.label));
  }

  const laneSpacingX = activeLanes.length <= 2 ? 360 : activeLanes.length === 3 ? 315 : 275;
  const startX = -((activeLanes.length - 1) * laneSpacingX) / 2;
  const visibleNodeSet = new Set(nodes.map((n) => n.id));
  const rowGap = 48;

  const assignPositions = () => {
    activeLanes.forEach((lane, colIdx) => {
      const colNodes = laneBuckets.get(lane);
      const x = startX + colIdx * laneSpacingX;
      const totalH = (colNodes.length - 1) * rowGap;
      const topY = -totalH / 2;
      colNodes.forEach((n, rowIdx) => {
        if (n.fx !== null && n.fy !== null) {
          n.x = n.fx;
          n.y = n.fy;
        } else {
          n.x = x;
          n.y = topY + rowIdx * rowGap;
        }
        n.vx = 0;
        n.vy = 0;
      });
    });
  };

  assignPositions();

  for (let pass = 0; pass < 4; pass++) {
    const order = pass % 2 === 0 ? activeLanes : [...activeLanes].reverse();
    for (const lane of order) {
      const colNodes = laneBuckets.get(lane);
      const baryMap = new Map();
      for (const n of colNodes) {
        let sumY = 0;
        let sumW = 0;
        for (const e of n.incidentEdges) {
          const other = e.sourceNode === n ? e.targetNode : e.sourceNode;
          if (!visibleNodeSet.has(other.id) || other.laneOrder === n.laneOrder) continue;
          const w = e.sharedCount || 1;
          sumY += other.y * w;
          sumW += w;
        }
        baryMap.set(n.id, sumW > 0 ? sumY / sumW : n.y);
      }
      colNodes.sort((a, b) => {
        const diff = baryMap.get(a.id) - baryMap.get(b.id);
        if (Math.abs(diff) > 0.5) return diff;
        return b.degree - a.degree || a.label.localeCompare(b.label);
      });
      assignPositions();
    }
  }

  const laneTitles = {
    0: "EVIDENCE SOURCES",
    1: "HOSTS / LOCATIONS",
    2: "USERS / ACTORS",
    3: "IPs / PROCESSES",
  };

  return activeLanes.map((lane, colIdx) => {
    const colNodes = laneBuckets.get(lane);
    const minY = Math.min(...colNodes.map((n) => n.y - n.r));
    return {
      lane,
      title: laneTitles[lane] || "ENTITIES",
      count: colNodes.length,
      x: startX + colIdx * laneSpacingX,
      topY: minY - 34,
    };
  });
}

function seedForceLayout(nodes) {
  const count = nodes.length;
  if (!count) return;
  if (count === 1) {
    nodes[0].x = 0;
    nodes[0].y = 0;
    return;
  }
  const ordered = [...nodes].sort((a, b) => a.laneOrder - b.laneOrder || b.degree - a.degree);
  const baseRadius = Math.max(120, Math.min(340, count * 10));
  ordered.forEach((n, idx) => {
    if (n.fx !== null && n.fy !== null) {
      n.x = n.fx;
      n.y = n.fy;
      return;
    }
    const angle = (idx / count) * Math.PI * 2 - Math.PI / 2;
    const ring = count > 20 && idx % 2 === 1 ? 0.65 : 1;
    n.x = Math.cos(angle) * baseRadius * ring;
    n.y = Math.sin(angle) * baseRadius * ring;
    n.vx = 0;
    n.vy = 0;
  });
}

function tickForcePhysics(nodes, edges, alpha) {
  const nLen = nodes.length;
  if (!nLen || nLen > 250) return;

  const repulsion = Math.min(4600, 1800 + nLen * 25);
  for (let i = 0; i < nLen; i++) {
    const a = nodes[i];
    for (let j = i + 1; j < nLen; j++) {
      const b = nodes[j];
      let dx = b.x - a.x;
      let dy = b.y - a.y;
      let distSq = dx * dx + dy * dy;
      if (distSq < 1) {
        dx = (i % 2 === 0 ? 1 : -1) * 0.7;
        dy = (j % 2 === 0 ? 1 : -1) * 0.7;
        distSq = dx * dx + dy * dy;
      }
      const dist = Math.sqrt(distSq);
      const force = (repulsion * alpha) / Math.max(distSq, 64);
      const fx = (dx / dist) * force;
      const fy = (dy / dist) * force;
      a.vx -= fx;
      a.vy -= fy;
      b.vx += fx;
      b.vy += fy;

      const minGap = a.r + b.r + 22;
      if (dist < minGap) {
        const push = ((minGap - dist) / dist) * 0.42;
        a.vx -= dx * push;
        a.vy -= dy * push;
        b.vx += dx * push;
        b.vy += dy * push;
      }
    }
  }

  for (const e of edges) {
    const a = e.sourceNode;
    const b = e.targetNode;
    const dx = b.x - a.x;
    const dy = b.y - a.y;
    const dist = Math.max(1, Math.sqrt(dx * dx + dy * dy));
    const ideal = 120 + (a.r + b.r) * 1.2;
    const pull = (dist - ideal) * 0.055 * alpha;
    const fx = (dx / dist) * pull;
    const fy = (dy / dist) * pull;
    a.vx += fx;
    a.vy += fy;
    b.vx -= fx;
    b.vy -= fy;
  }

  for (const n of nodes) {
    if (n.fx !== null && n.fy !== null) {
      n.x = n.fx;
      n.y = n.fy;
      n.vx = 0;
      n.vy = 0;
      continue;
    }
    n.vx += -n.x * 0.018 * alpha;
    n.vy += -n.y * 0.018 * alpha;
    n.vx *= 0.82;
    n.vy *= 0.82;
    n.x += Math.max(-24, Math.min(24, n.vx));
    n.y += Math.max(-24, Math.min(24, n.vy));
  }
}

function getEdgeControlPoints(e, layoutMode) {
  const x1 = e.sourceNode.x;
  const y1 = e.sourceNode.y;
  const x2 = e.targetNode.x;
  const y2 = e.targetNode.y;

  if (layoutMode !== "structure") {
    return { x1, y1, cx1: (x1 + x2) / 2, cy1: (y1 + y2) / 2, cx2: (x1 + x2) / 2, cy2: (y1 + y2) / 2, x2, y2, linear: true };
  }

  const dx = x2 - x1;
  if (Math.abs(dx) < 28) {
    const spanY = Math.abs(y2 - y1);
    const bow = Math.min(130, 44 + spanY * 0.22);
    return { x1, y1, cx1: x1 + bow, cy1: y1, cx2: x2 + bow, cy2: y2, x2, y2, linear: false };
  }

  return {
    x1,
    y1,
    cx1: x1 + dx * 0.45,
    cy1: y1,
    cx2: x2 - dx * 0.45,
    cy2: y2,
    x2,
    y2,
    linear: false,
  };
}

function evalCubic(p0, p1, p2, p3, t) {
  const u = 1 - t;
  return u * u * u * p0 + 3 * u * u * t * p1 + 3 * u * t * t * p2 + t * t * t * p3;
}

function pointToSegmentDist(px, py, x1, y1, x2, y2) {
  const dx = x2 - x1;
  const dy = y2 - y1;
  const lenSq = dx * dx + dy * dy;
  if (lenSq === 0) return Math.hypot(px - x1, py - y1);
  const t = Math.max(0, Math.min(1, ((px - x1) * dx + (py - y1) * dy) / lenSq));
  return Math.hypot(px - (x1 + t * dx), py - (y1 + t * dy));
}

function distToEdgeCurve(px, py, edge, layoutMode) {
  const cp = getEdgeControlPoints(edge, layoutMode);
  if (cp.linear) {
    return pointToSegmentDist(px, py, cp.x1, cp.y1, cp.x2, cp.y2);
  }
  let minD = Infinity;
  let prevX = cp.x1;
  let prevY = cp.y1;
  const steps = 14;
  for (let i = 1; i <= steps; i++) {
    const t = i / steps;
    const nx = evalCubic(cp.x1, cp.cx1, cp.cx2, cp.x2, t);
    const ny = evalCubic(cp.y1, cp.cy1, cp.cy2, cp.y2, t);
    const d = pointToSegmentDist(px, py, prevX, prevY, nx, ny);
    if (d < minD) minD = d;
    prevX = nx;
    prevY = ny;
  }
  return minD;
}

function renderInspector(container, fullModel) {
  const host = container.querySelector("#graphInspectorHost");
  if (!host) return;

  const sel = state.graphSelectedItem;

  if (sel?.kind === "node") {
    const node = fullModel.nodeMap.get(sel.id);
    if (node) {
      const style = getEntityStyle(node.prefix);
      const incidentSorted = [...node.incidentEdges].sort((a, b) => b.sharedCount - a.sharedCount);
      const shownEvents = node.sortedEventIds.slice(0, 60);
      const extraEvents = node.sortedEventIds.length - shownEvents.length;

      host.innerHTML = `
        <div style="display:flex; justify-content:space-between; align-items:flex-start; gap:8px;">
          <div style="min-width:0;">
            <div style="display:flex; align-items:center; gap:6px; flex-wrap:wrap;">
              <span class="badge" style="color:${style.color}; border-color:${style.color}; background:rgba(15,23,42,0.7);">${esc(node.prefix)}</span>
              <span class="badge badge-ok">Case DB Verified</span>
            </div>
            <div class="mono" style="font-size:14px; font-weight:700; color:var(--text-primary); margin-top:6px; word-break:break-word;">${esc(node.id)}</div>
          </div>
          <button type="button" class="btn ghost btn-xs" id="clearInspectBtn">${icon("close", 13)}</button>
        </div>

        <div class="status-banner info" style="flex-direction:column; align-items:flex-start; gap:4px;">
          <div class="ev-meta-label" style="color:var(--accent-strong);">Specific Verified Reason</div>
          <div style="font-size:12.5px; line-height:1.5; color:var(--text-primary);">${esc(node.summaryReason)}</div>
        </div>

        <div class="ev-meta-grid" style="margin-bottom:0;">
          <div><div class="ev-meta-label">Connections</div><div class="ev-meta-val tabular">${node.degree}</div></div>
          <div><div class="ev-meta-label">Total Events</div><div class="ev-meta-val tabular">${node.eventCount}</div></div>
          <div><div class="ev-meta-label">First Seen (UTC)</div><div class="ev-meta-val mono" style="font-size:11.5px;">${esc(formatUtcShort(node.firstSeen))}</div></div>
          <div><div class="ev-meta-label">Last Seen (UTC)</div><div class="ev-meta-val mono" style="font-size:11.5px;">${esc(formatUtcShort(node.lastSeen))}</div></div>
        </div>

        <div>
          <div class="ev-meta-label" style="margin-bottom:6px;">Interconnected Entities &amp; Why Connected (${incidentSorted.length})</div>
          <div class="activity-list">
            ${
              incidentSorted.length
                ? incidentSorted
                    .slice(0, 18)
                    .map((edge) => {
                      const other = edge.sourceNode === node ? edge.targetNode : edge.sourceNode;
                      const st = getEntityStyle(other.prefix);
                      return `
                        <div class="activity-item" style="flex-direction:column; align-items:stretch; gap:5px; cursor:pointer;" data-inspect-edge-src="${esc(edge.source)}" data-inspect-edge-tgt="${esc(edge.target)}">
                          <div style="display:flex; justify-content:space-between; align-items:center; gap:6px;">
                            <span class="mono" style="font-size:12px; font-weight:600; color:var(--text-primary);">
                              <span class="legend-dot" style="background:${st.color}; margin-right:6px;"></span>${esc(other.id)}
                            </span>
                            <span class="badge badge-accent">${edge.sharedCount} shared</span>
                          </div>
                          <div class="muted" style="font-size:11.5px; line-height:1.45;">${esc(edge.reason)}</div>
                        </div>`;
                    })
                    .join("")
                : `<span class="muted" style="font-size:12px;">No co-occurrence edges linked to this entity.</span>`
            }
          </div>
        </div>

        <div>
          <div class="ev-meta-label" style="margin-bottom:6px;">Linked Event IDs (${node.sortedEventIds.length})</div>
          <div class="event-chip-list">
            ${
              shownEvents.length
                ? shownEvents.map((id) => `<button type="button" class="cite-link" data-inspect-event-id="${id}">#${id}</button>`).join("") +
                  (extraEvents > 0 ? `<span class="muted" style="font-size:11.5px;">+${extraEvents} more</span>` : "")
                : `<span class="muted" style="font-size:12px;">No shared edge events recorded.</span>`
            }
          </div>
        </div>
      `;

      wireInspectorEvents(host, container, fullModel);
      return;
    }
  }

  if (sel?.kind === "edge") {
    const edge = fullModel.edges.find((e) => e.source === sel.source && e.target === sel.target);
    if (edge) {
      const shownEvents = edge.eventIds.slice(0, 80);
      const extraEvents = edge.eventIds.length - shownEvents.length;
      const sampleRecords = edge.eventIds
        .slice(0, 5)
        .map((id) => fullModel.eventById.get(id))
        .filter(Boolean);

      host.innerHTML = `
        <div style="display:flex; justify-content:space-between; align-items:flex-start; gap:8px;">
          <div>
            <div style="display:flex; align-items:center; gap:6px; flex-wrap:wrap;">
              <span class="badge badge-accent">Interconnected Link</span>
              <span class="badge badge-ok">Case DB Verified</span>
            </div>
            <div class="mono" style="font-size:12.5px; font-weight:700; color:var(--text-primary); margin-top:6px; word-break:break-word;">
              ${esc(edge.source)} <span style="color:var(--accent-strong);">↔</span> ${esc(edge.target)}
            </div>
          </div>
          <button type="button" class="btn ghost btn-xs" id="clearInspectBtn">${icon("close", 13)}</button>
        </div>

        <div class="status-banner info" style="flex-direction:column; align-items:flex-start; gap:4px;">
          <div class="ev-meta-label" style="color:var(--accent-strong);">Specific Verified Reason Why Connected</div>
          <div style="font-size:12.5px; line-height:1.5; color:var(--text-primary);">${esc(edge.reason)}</div>
        </div>

        <div class="ev-meta-grid" style="margin-bottom:0;">
          <div><div class="ev-meta-label">Shared Events</div><div class="ev-meta-val tabular">${edge.sharedCount}</div></div>
          <div><div class="ev-meta-label">First Seen (UTC)</div><div class="ev-meta-val mono" style="font-size:11.5px;">${esc(formatUtcShort(edge.firstSeen))}</div></div>
          <div><div class="ev-meta-label">Last Seen (UTC)</div><div class="ev-meta-val mono" style="font-size:11.5px;">${esc(formatUtcShort(edge.lastSeen))}</div></div>
        </div>

        <div class="toolbar-group">
          <button type="button" class="btn secondary btn-xs" data-jump-node="${esc(edge.source)}">Inspect ${esc(edge.source)}</button>
          <button type="button" class="btn secondary btn-xs" data-jump-node="${esc(edge.target)}">Inspect ${esc(edge.target)}</button>
        </div>

        ${
          sampleRecords.length
            ? `
          <div>
            <div class="ev-meta-label" style="margin-bottom:6px;">Verified Evidence Record(s)</div>
            <div class="activity-list">
              ${sampleRecords
                .map(
                  (ev) => `
                <div class="activity-item" style="flex-direction:column; align-items:stretch; gap:4px;">
                  <div style="display:flex; justify-content:space-between; align-items:center; gap:6px;">
                    <button type="button" class="cite-link" data-inspect-event-id="${ev.id}">[Event #${ev.id}]</button>
                    <span class="mono muted" style="font-size:11px;">${esc(ev.action || "event")} · ${esc(formatUtcShort(ev.timestamp_utc))}</span>
                  </div>
                  <div style="font-size:12px; color:var(--text-secondary); line-height:1.45;">${esc(summarizeMessageSnippet(ev.message, 190))}</div>
                </div>`
                )
                .join("")}
            </div>
          </div>`
            : ""
        }

        <div>
          <div class="ev-meta-label" style="margin-bottom:6px;">Linked Event IDs (${edge.eventIds.length})</div>
          <div class="event-chip-list">
            ${
              shownEvents.map((id) => `<button type="button" class="cite-link" data-inspect-event-id="${id}">#${id}</button>`).join("") +
              (extraEvents > 0 ? `<span class="muted" style="font-size:11.5px;">+${extraEvents} more</span>` : "")
            }
          </div>
        </div>
      `;

      wireInspectorEvents(host, container, fullModel);
      return;
    }
  }

  // Default Inspector view: Case graph breakdown + clickable top interconnected pairs
  const topEdges = [...fullModel.edges].sort((a, b) => b.sharedCount - a.sharedCount).slice(0, 6);
  const topHubs = [...fullModel.nodes].sort((a, b) => b.degree - a.degree || b.eventCount - a.eventCount).slice(0, 6);
  const noEdgesHint =
    fullModel.nodes.length > 0 && fullModel.edges.length === 0
      ? `<div class="status-banner info" style="font-size:12px;">
          These ${fullModel.nodes.length} source entities have 0 co-occurrence edges because the ingested CSV records did not contain linked user, host, or IP entity fields.
        </div>`
      : "";

  host.innerHTML = `
    <div>
      <div style="display:flex; align-items:center; justify-content:space-between; gap:6px;">
        <div class="ev-meta-label">Verified Graph Inspector</div>
        <span class="badge badge-ok">Case DB Only</span>
      </div>
      <p class="muted" style="font-size:12.5px; margin:6px 0 0; line-height:1.5;">
        Click any <b>interconnected line (edge)</b> or <b>entity node</b> to see the <b>specific verified reason</b> explaining why they are connected, its <b>First Seen (UTC)</b> timestamp, and linked <b>Event IDs</b>.
      </p>
    </div>

    ${noEdgesHint}

    ${
      topEdges.length
        ? `
      <div>
        <div class="ev-meta-label" style="margin-bottom:6px;">Top Interconnected Links (Click to inspect reason)</div>
        <div class="activity-list">
          ${topEdges
            .map(
              (edge) => `
            <button type="button" class="activity-item" style="cursor:pointer; width:100%; text-align:left; flex-direction:column; align-items:stretch; gap:4px;"
              data-inspect-edge-src="${esc(edge.source)}" data-inspect-edge-tgt="${esc(edge.target)}">
              <div style="display:flex; justify-content:space-between; align-items:center; gap:6px;">
                <span class="mono" style="font-size:11.5px; font-weight:600; color:var(--text-primary); word-break:break-word;">
                  ${esc(getEntityLabel(edge.source))} ↔ ${esc(getEntityLabel(edge.target))}
                </span>
                <span class="badge badge-accent">${edge.sharedCount}</span>
              </div>
              <div class="muted" style="font-size:11.5px; line-height:1.4;">${esc(summarizeMessageSnippet(edge.reason, 115))}</div>
            </button>`
            )
            .join("")}
        </div>
      </div>`
        : ""
    }

    <div>
      <div class="ev-meta-label" style="margin-bottom:6px;">Key Structural Entities</div>
      <div class="activity-list">
        ${
          topHubs.length
            ? topHubs
                .map((n) => {
                  const st = getEntityStyle(n.prefix);
                  return `
                  <button type="button" class="activity-item" style="cursor:pointer; width:100%; text-align:left;" data-jump-node="${esc(n.id)}">
                    <span class="mono" style="font-size:12px; color:var(--text-primary); overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">
                      <span class="legend-dot" style="background:${st.color}; margin-right:6px;"></span>${esc(n.id)}
                    </span>
                    <span class="mono muted" style="font-size:11px; flex-shrink:0;">${n.degree ? `${n.degree} links` : `${n.eventCount} ev`}</span>
                  </button>`;
                })
                .join("")
            : `<div class="muted" style="font-size:12px;">No entities in this investigation yet.</div>`
        }
      </div>
    </div>
  `;

  wireInspectorEvents(host, container, fullModel);
}

function wireInspectorEvents(host, container, fullModel) {
  host.querySelector("#clearInspectBtn")?.addEventListener("click", () => {
    state.graphSelectedItem = null;
    renderInspector(container, fullModel);
    activeController?.draw();
  });

  host.querySelectorAll("[data-jump-node]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const id = btn.getAttribute("data-jump-node");
      state.graphSelectedItem = { kind: "node", id };
      activeController?.ensureNodeVisible(id);
      renderInspector(container, fullModel);
      activeController?.focusNode(id);
    });
  });

  host.querySelectorAll("[data-inspect-edge-src]").forEach((el) => {
    el.addEventListener("click", () => {
      const source = el.getAttribute("data-inspect-edge-src");
      const target = el.getAttribute("data-inspect-edge-tgt");
      state.graphSelectedItem = { kind: "edge", source, target };
      activeController?.ensureNodeVisible(source);
      activeController?.ensureNodeVisible(target);
      renderInspector(container, fullModel);
      activeController?.draw();
    });
  });

  host.querySelectorAll("[data-inspect-event-id]").forEach((btn) => {
    btn.addEventListener("click", () => {
      openContextDrawer("event", Number(btn.getAttribute("data-inspect-event-id")));
    });
  });
}

function mountCanvasGraph(container, fullModel) {
  destroyGraphController();

  const wrap = container.querySelector("#graphCanvasHost");
  if (!wrap) return;

  if (!fullModel.nodes.length) {
    wrap.innerHTML = `<div class="empty-state" style="height:100%; justify-content:center;">No entities extracted yet. Process structured logs in Evidence Vault to populate the network graph.</div>`;
    return;
  }

  const isDense = fullModel.nodes.length > DENSE_THRESHOLD;

  wrap.innerHTML = `
    <canvas id="echolockGraphCanvas" class="graph-canvas"></canvas>
    <div class="graph-controls-overlay">
      <div class="segmented" style="background:rgba(8,13,23,0.92);">
        <button type="button" class="seg-btn ${state.graphLayoutMode === "structure" ? "active" : ""}" data-layout-mode="structure" style="padding:3px 8px; font-size:11.5px;">Structure</button>
        <button type="button" class="seg-btn ${state.graphLayoutMode === "force" ? "active" : ""}" data-layout-mode="force" style="padding:3px 8px; font-size:11.5px;">Force</button>
      </div>
      ${
        isDense
          ? `<select id="graphHubSelect" class="select select-inline" style="padding:4px 7px; font-size:11.5px; background:rgba(8,13,23,0.92);" title="Scope for large graph">
              <option value="100" ${state.graphHubLimit === 100 ? "selected" : ""}>Top 100 Hubs</option>
              <option value="220" ${state.graphHubLimit === 220 ? "selected" : ""}>Top 220 Hubs</option>
              <option value="0" ${state.graphHubLimit === 0 ? "selected" : ""}>All (${fullModel.nodes.length})</option>
            </select>`
          : ""
      }
      <button type="button" class="btn secondary btn-xs" id="graphZoomInBtn" title="Zoom in">+</button>
      <button type="button" class="btn secondary btn-xs" id="graphZoomOutBtn" title="Zoom out">−</button>
      <button type="button" class="btn secondary btn-xs" id="graphResetViewBtn">${icon("refresh", 12)} Reset View</button>
    </div>
    <div class="graph-tooltip" id="graphCanvasTooltip">
      <span>Loading structured graph...</span>
      <span class="mono muted" id="graphMatchSummary"></span>
    </div>
  `;

  const canvas = wrap.querySelector("#echolockGraphCanvas");
  const tooltipEl = wrap.querySelector("#graphCanvasTooltip");
  const ctx = canvas.getContext("2d");

  const transform = { x: 0, y: 0, scale: 1 };
  let alpha = 0;
  let rafId = null;
  let destroyed = false;
  let hoveredItem = null;
  let dragMode = null;
  let dragNode = null;
  let pointerStart = { x: 0, y: 0 };
  let panStart = { x: 0, y: 0 };
  let movedDist = 0;

  let subgraph = selectVisibleSubgraph(fullModel, state.graphFilter, state.graphHubLimit);
  let laneHeaders = [];

  function runCurrentLayout() {
    if (rafId) {
      cancelAnimationFrame(rafId);
      rafId = null;
    }
    if (state.graphLayoutMode === "structure") {
      laneHeaders = applyLogicalStructureLayout(subgraph.nodes, subgraph.edges);
      alpha = 0;
    } else {
      laneHeaders = [];
      seedForceLayout(subgraph.nodes);
      if (subgraph.nodes.length <= 250) {
        const preTicks = subgraph.nodes.length <= 100 ? 110 : 60;
        for (let i = 0; i < preTicks; i++) {
          tickForcePhysics(subgraph.nodes, subgraph.edges, Math.max(0.08, 1 - i / preTicks));
        }
      }
      alpha = 0;
    }
  }

  function getCanvasSize() {
    const rect = wrap.getBoundingClientRect();
    return { width: Math.max(300, rect.width), height: Math.max(320, rect.height) };
  }

  function resizeCanvas() {
    const { width, height } = getCanvasSize();
    const dpr = window.devicePixelRatio || 1;
    canvas.width = Math.round(width * dpr);
    canvas.height = Math.round(height * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  }

  function fitView() {
    const { width, height } = getCanvasSize();
    const nodes = subgraph.nodes;
    if (!nodes.length) return;

    let minX = Infinity;
    let maxX = -Infinity;
    let minY = Infinity;
    let maxY = -Infinity;
    for (const n of nodes) {
      minX = Math.min(minX, n.x - n.r - 85);
      maxX = Math.max(maxX, n.x + n.r + 120);
      minY = Math.min(minY, n.y - n.r - 45);
      maxY = Math.max(maxY, n.y + n.r + 45);
    }
    for (const lh of laneHeaders) {
      minY = Math.min(minY, lh.topY - 16);
    }

    const spanW = Math.max(200, maxX - minX);
    const spanH = Math.max(180, maxY - minY);
    const padX = 32;
    const padTop = 44;
    const padBottom = 48;
    const scale = Math.max(
      0.18,
      Math.min(1.4, Math.min((width - padX * 2) / spanW, (height - padTop - padBottom) / spanH))
    );
    const cx = (minX + maxX) / 2;
    const cy = (minY + maxY) / 2;

    transform.scale = scale;
    transform.x = width / 2 - cx * scale;
    transform.y = (height + padTop - padBottom) / 2 - cy * scale;
  }

  function screenToWorld(sx, sy) {
    return {
      x: (sx - transform.x) / transform.scale,
      y: (sy - transform.y) / transform.scale,
    };
  }

  function hitTest(sx, sy) {
    const w = screenToWorld(sx, sy);
    const nodePad = 6 / transform.scale;
    for (let i = subgraph.nodes.length - 1; i >= 0; i--) {
      const n = subgraph.nodes[i];
      if (Math.hypot(w.x - n.x, w.y - n.y) <= n.r + nodePad) {
        return { kind: "node", node: n };
      }
    }

    const edgePad = 8 / transform.scale;
    let bestEdge = null;
    let bestDist = Infinity;
    for (const e of subgraph.edges) {
      const d = distToEdgeCurve(w.x, w.y, e, state.graphLayoutMode);
      const threshold = Math.max(edgePad, e.lineWidth / 2 + 5 / transform.scale);
      if (d <= threshold && d < bestDist) {
        bestDist = d;
        bestEdge = e;
      }
    }
    return bestEdge ? { kind: "edge", edge: bestEdge } : null;
  }

  function updateTooltip() {
    if (!tooltipEl) return;
    const left = tooltipEl.firstElementChild;
    const right = tooltipEl.querySelector("#graphMatchSummary");

    if (hoveredItem?.kind === "node") {
      const n = hoveredItem.node;
      left.innerHTML = `<b style="color:var(--accent-strong);">${esc(n.id)}</b> — ${esc(summarizeMessageSnippet(n.summaryReason, 95))}`;
    } else if (hoveredItem?.kind === "edge") {
      const e = hoveredItem.edge;
      left.innerHTML = `<b style="color:var(--accent-strong);">${esc(getEntityLabel(e.source))} ↔ ${esc(getEntityLabel(e.target))}</b> — ${esc(summarizeMessageSnippet(e.reason, 100))}`;
    } else if (state.graphSelectedItem?.kind === "node") {
      const n = fullModel.nodeMap.get(state.graphSelectedItem.id);
      if (n) {
        left.innerHTML = `<b style="color:var(--accent-strong);">${esc(n.id)}</b> — ${esc(summarizeMessageSnippet(n.summaryReason, 95))}`;
      }
    } else if (state.graphSelectedItem?.kind === "edge") {
      const e = fullModel.edges.find(
        (ed) => ed.source === state.graphSelectedItem.source && ed.target === state.graphSelectedItem.target
      );
      if (e) {
        left.innerHTML = `<b style="color:var(--accent-strong);">${esc(getEntityLabel(e.source))} ↔ ${esc(getEntityLabel(e.target))}</b> — ${esc(summarizeMessageSnippet(e.reason, 100))}`;
      }
    } else {
      left.textContent =
        subgraph.truncatedDense && !subgraph.filtered
          ? `Showing top ${subgraph.nodes.length} structural hubs of ${fullModel.nodes.length.toLocaleString()} entities — search or click any node/edge to inspect`
          : "Click any interconnected node or edge to inspect the verified reason & linked events · Drag to move · Scroll to zoom";
    }

    if (right) {
      right.textContent =
        subgraph.nodes.length < fullModel.nodes.length
          ? `${subgraph.nodes.length}/${fullModel.nodes.length.toLocaleString()} entities · ${subgraph.edges.length}/${fullModel.edges.length.toLocaleString()} edges`
          : `${subgraph.nodes.length} entities · ${subgraph.edges.length} edges`;
    }
  }

  function draw() {
    if (destroyed) return;
    const { width, height } = getCanvasSize();
    ctx.clearRect(0, 0, width, height);

    ctx.save();
    ctx.translate(transform.x, transform.y);
    ctx.scale(transform.scale, transform.scale);

    if (state.graphLayoutMode === "structure" && laneHeaders.length) {
      const minY = Math.min(...subgraph.nodes.map((n) => n.y - n.r)) - 14;
      const maxY = Math.max(...subgraph.nodes.map((n) => n.y + n.r)) + 26;
      const laneW = laneHeaders.length <= 2 ? 290 : 238;

      for (const lh of laneHeaders) {
        ctx.fillStyle = "rgba(22, 24, 29, 0.55)";
        ctx.strokeStyle = "rgba(255, 255, 255, 0.08)";
        ctx.lineWidth = 1;
        ctx.beginPath();
        ctx.roundRect(lh.x - laneW / 2, minY, laneW, Math.max(90, maxY - minY), 8);
        ctx.fill();
        ctx.stroke();

        const titleText = `${lh.title} (${lh.count})`;
        ctx.font = "700 10px ui-monospace, Consolas, monospace";
        ctx.fillStyle = "#8b929e";
        ctx.textAlign = "center";
        ctx.textBaseline = "bottom";
        ctx.fillText(titleText, lh.x, lh.topY + 12);
      }
    }

    const sel = state.graphSelectedItem;
    const selNodeId = sel?.kind === "node" ? sel.id : null;
    const selEdgeKey = sel?.kind === "edge" ? `${sel.source}__${sel.target}` : null;
    const hovNodeId = hoveredItem?.kind === "node" ? hoveredItem.node.id : null;
    const hovEdgeKey = hoveredItem?.kind === "edge" ? hoveredItem.edge.key : null;
    const hasFocus = Boolean(selNodeId || selEdgeKey || hovNodeId || hovEdgeKey);

    for (const e of subgraph.edges) {
      const isSelected = selEdgeKey === e.key || (selNodeId && (e.source === selNodeId || e.target === selNodeId));
      const isHovered = hovEdgeKey === e.key || (hovNodeId && (e.source === hovNodeId || e.target === hovNodeId));
      const isActive = isSelected || isHovered;

      const cp = getEdgeControlPoints(e, state.graphLayoutMode);
      ctx.beginPath();
      ctx.moveTo(cp.x1, cp.y1);
      if (cp.linear) {
        ctx.lineTo(cp.x2, cp.y2);
      } else {
        ctx.bezierCurveTo(cp.cx1, cp.cy1, cp.cx2, cp.cy2, cp.x2, cp.y2);
      }

      if (isActive) {
        ctx.strokeStyle = e.hasMitreAlert ? "rgba(239, 68, 68, 0.92)" : "rgba(96, 165, 250, 0.90)";
        ctx.lineWidth = e.lineWidth + 1.2 / transform.scale;
      } else if (hasFocus) {
        ctx.strokeStyle = "rgba(148, 163, 184, 0.12)";
        ctx.lineWidth = Math.max(0.8, e.lineWidth * 0.75);
      } else {
        ctx.strokeStyle = e.hasMitreAlert ? "rgba(239, 68, 68, 0.45)" : "rgba(148, 163, 184, 0.28)";
        ctx.lineWidth = e.lineWidth;
      }
      ctx.stroke();

      if (selEdgeKey === e.key || hovEdgeKey === e.key) {
        const mx = cp.linear ? (cp.x1 + cp.x2) / 2 : evalCubic(cp.x1, cp.cx1, cp.cx2, cp.x2, 0.5);
        const my = cp.linear ? (cp.y1 + cp.y2) / 2 : evalCubic(cp.y1, cp.cy1, cp.cy2, cp.y2, 0.5);
        const badgeTxt = `${e.sharedCount} ev`;
        ctx.font = "700 10.5px ui-monospace, Consolas, monospace";
        const tw = ctx.measureText(badgeTxt).width + 10;
        ctx.fillStyle = "#0e131f";
        ctx.strokeStyle = "#60a5fa";
        ctx.lineWidth = 1.2;
        ctx.beginPath();
        ctx.roundRect(mx - tw / 2, my - 9, tw, 18, 4);
        ctx.fill();
        ctx.stroke();
        ctx.fillStyle = "#eceef2";
        ctx.textAlign = "center";
        ctx.textBaseline = "middle";
        ctx.fillText(badgeTxt, mx, my);
      }
    }

    const showAllLabels = subgraph.nodes.length <= 80 || transform.scale >= 0.75;

    for (const n of subgraph.nodes) {
      const style = getEntityStyle(n.prefix);
      const isSelected = selNodeId === n.id;
      const isHovered = hovNodeId === n.id;
      const isDirectSearchMatch = subgraph.directIds ? subgraph.directIds.has(n.id) : false;
      const isNeighbor =
        (selNodeId && n.neighbors.has(selNodeId)) ||
        (hovNodeId && n.neighbors.has(hovNodeId)) ||
        (sel?.kind === "edge" && (n.id === sel.source || n.id === sel.target)) ||
        (hoveredItem?.kind === "edge" && (n.id === hoveredItem.edge.source || n.id === hoveredItem.edge.target));
      const dimmed = hasFocus && !isSelected && !isHovered && !isNeighbor;

      ctx.save();
      ctx.globalAlpha = dimmed ? 0.28 : 1;

      if (isSelected || isHovered || isDirectSearchMatch) {
        ctx.beginPath();
        ctx.arc(n.x, n.y, n.r + 5, 0, Math.PI * 2);
        ctx.fillStyle = style.glow;
        ctx.fill();
      }

      ctx.beginPath();
      ctx.arc(n.x, n.y, n.r, 0, Math.PI * 2);
      ctx.fillStyle = isSelected || isHovered ? style.color : `${style.color}38`;
      ctx.fill();
      ctx.lineWidth = isSelected ? 2.6 : isHovered || isNeighbor || isDirectSearchMatch ? 2 : 1.5;
      ctx.strokeStyle = isSelected ? "#f3f4f6" : n.hasMitreAlert ? "#bd5252" : style.color;
      ctx.stroke();

      if (showAllLabels || isSelected || isHovered || isNeighbor || isDirectSearchMatch) {
        const maxChars = state.graphLayoutMode === "structure" ? 26 : 18;
        const text = n.label.length > maxChars ? `${n.label.slice(0, maxChars - 1)}…` : n.label;
        const fontSize = Math.max(9.5, Math.min(12.5, 11 / Math.pow(transform.scale, 0.25)));
        ctx.font = `600 ${fontSize}px ui-monospace, Consolas, monospace`;

        if (state.graphLayoutMode === "structure") {
          ctx.textAlign = "left";
          ctx.textBaseline = "middle";
          const tx = n.x + n.r + 7;
          const ty = n.y;
          const tw = ctx.measureText(text).width;
          ctx.fillStyle = "rgba(11, 12, 15, 0.88)";
          ctx.fillRect(tx - 3, ty - fontSize / 2 - 2, tw + 6, fontSize + 4);
          ctx.fillStyle = isSelected || isHovered ? "#ffffff" : "#d8dde6";
          ctx.fillText(text, tx, ty);
        } else {
          ctx.textAlign = "center";
          ctx.textBaseline = "top";
          const ty = n.y + n.r + 5;
          const tw = ctx.measureText(text).width;
          ctx.fillStyle = "rgba(11, 12, 15, 0.85)";
          ctx.fillRect(n.x - tw / 2 - 4, ty - 1, tw + 8, fontSize + 4);
          ctx.fillStyle = isSelected || isHovered ? "#ffffff" : "#c2c8d1";
          ctx.fillText(text, n.x, ty);
        }
      }

      ctx.restore();
    }

    ctx.restore();
    updateTooltip();
  }

  function stepForceFrame() {
    if (destroyed || state.graphLayoutMode !== "force") return;
    if (alpha > 0.015) {
      tickForcePhysics(subgraph.nodes, subgraph.edges, alpha);
      alpha *= 0.94;
      draw();
      rafId = requestAnimationFrame(stepForceFrame);
    } else {
      rafId = null;
      draw();
    }
  }

  function zoomAt(sx, sy, factor) {
    const prevScale = transform.scale;
    const nextScale = Math.max(0.18, Math.min(4.0, prevScale * factor));
    const ratio = nextScale / prevScale;
    transform.x = sx - (sx - transform.x) * ratio;
    transform.y = sy - (sy - transform.y) * ratio;
    transform.scale = nextScale;
    draw();
  }

  const onPointerDown = (e) => {
    const rect = canvas.getBoundingClientRect();
    const sx = e.clientX - rect.left;
    const sy = e.clientY - rect.top;
    pointerStart = { x: sx, y: sy };
    movedDist = 0;

    const hit = hitTest(sx, sy);
    if (hit?.kind === "node") {
      dragMode = "node";
      dragNode = hit.node;
      dragNode.fx = dragNode.x;
      dragNode.fy = dragNode.y;
      canvas.classList.add("dragging");
      canvas.setPointerCapture(e.pointerId);
    } else {
      dragMode = "pan";
      panStart = { x: transform.x, y: transform.y };
      canvas.classList.add("dragging");
      canvas.setPointerCapture(e.pointerId);
    }
  };

  const onPointerMove = (e) => {
    const rect = canvas.getBoundingClientRect();
    const sx = e.clientX - rect.left;
    const sy = e.clientY - rect.top;

    if (dragMode === "node" && dragNode) {
      movedDist = Math.max(movedDist, Math.hypot(sx - pointerStart.x, sy - pointerStart.y));
      const w = screenToWorld(sx, sy);
      dragNode.fx = w.x;
      dragNode.fy = w.y;
      dragNode.x = w.x;
      dragNode.y = w.y;
      if (state.graphLayoutMode === "force" && subgraph.nodes.length <= 250) {
        alpha = Math.max(alpha, 0.12);
        if (!rafId) rafId = requestAnimationFrame(stepForceFrame);
      } else {
        draw();
      }
      return;
    }

    if (dragMode === "pan") {
      const dx = sx - pointerStart.x;
      const dy = sy - pointerStart.y;
      movedDist = Math.max(movedDist, Math.hypot(dx, dy));
      transform.x = panStart.x + dx;
      transform.y = panStart.y + dy;
      draw();
      return;
    }

    const hit = hitTest(sx, sy);
    hoveredItem = hit;
    canvas.classList.toggle("hover-item", Boolean(hit));
    draw();
  };

  const onPointerUp = (e) => {
    const rect = canvas.getBoundingClientRect();
    const sx = e.clientX - rect.left;
    const sy = e.clientY - rect.top;
    const wasClick = movedDist < 5;

    if (canvas.hasPointerCapture(e.pointerId)) {
      canvas.releasePointerCapture(e.pointerId);
    }
    canvas.classList.remove("dragging");

    if (wasClick) {
      const hit = hitTest(sx, sy);
      if (hit?.kind === "node") {
        state.graphSelectedItem = { kind: "node", id: hit.node.id };
      } else if (hit?.kind === "edge") {
        state.graphSelectedItem = { kind: "edge", source: hit.edge.source, target: hit.edge.target };
      } else {
        state.graphSelectedItem = null;
      }
      renderInspector(container, fullModel);
      draw();
    }

    dragMode = null;
    dragNode = null;
  };

  const onWheel = (e) => {
    e.preventDefault();
    const rect = canvas.getBoundingClientRect();
    const sx = e.clientX - rect.left;
    const sy = e.clientY - rect.top;
    zoomAt(sx, sy, e.deltaY < 0 ? 1.14 : 0.88);
  };

  canvas.addEventListener("pointerdown", onPointerDown);
  canvas.addEventListener("pointermove", onPointerMove);
  canvas.addEventListener("pointerup", onPointerUp);
  canvas.addEventListener("wheel", onWheel, { passive: false });

  wrap.querySelectorAll("[data-layout-mode]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const nextMode = btn.getAttribute("data-layout-mode");
      if (nextMode === state.graphLayoutMode) return;
      state.graphLayoutMode = nextMode;
      wrap.querySelectorAll("[data-layout-mode]").forEach((b) => b.classList.toggle("active", b === btn));
      for (const n of fullModel.nodes) {
        n.fx = null;
        n.fy = null;
      }
      runCurrentLayout();
      fitView();
      draw();
    });
  });

  wrap.querySelector("#graphHubSelect")?.addEventListener("change", (e) => {
    state.graphHubLimit = Number(e.target.value);
    subgraph = selectVisibleSubgraph(fullModel, state.graphFilter, state.graphHubLimit);
    runCurrentLayout();
    fitView();
    draw();
  });

  wrap.querySelector("#graphZoomInBtn")?.addEventListener("click", () => {
    const { width, height } = getCanvasSize();
    zoomAt(width / 2, height / 2, 1.25);
  });

  wrap.querySelector("#graphZoomOutBtn")?.addEventListener("click", () => {
    const { width, height } = getCanvasSize();
    zoomAt(width / 2, height / 2, 0.8);
  });

  wrap.querySelector("#graphResetViewBtn")?.addEventListener("click", () => {
    for (const n of fullModel.nodes) {
      n.fx = null;
      n.fy = null;
    }
    state.graphSelectedItem = null;
    subgraph = selectVisibleSubgraph(fullModel, state.graphFilter, state.graphHubLimit);
    runCurrentLayout();
    fitView();
    renderInspector(container, fullModel);
    draw();
  });

  const resizeObserver = new ResizeObserver(() => {
    resizeCanvas();
    draw();
  });
  resizeObserver.observe(wrap);

  resizeCanvas();
  runCurrentLayout();
  fitView();
  draw();

  activeController = {
    draw,
    applyFilter: (query) => {
      subgraph = selectVisibleSubgraph(fullModel, query, state.graphHubLimit);
      runCurrentLayout();
      fitView();
      draw();
    },
    ensureNodeVisible: (nodeId) => {
      if (!subgraph.nodes.some((n) => n.id === nodeId)) {
        const extra = fullModel.nodeMap.get(nodeId);
        if (extra) {
          subgraph = selectVisibleSubgraph(fullModel, state.graphFilter, state.graphHubLimit);
          if (!subgraph.nodes.some((n) => n.id === nodeId)) {
            subgraph.nodes.push(extra);
          }
          runCurrentLayout();
        }
      }
    },
    focusNode: (nodeId) => {
      const n = subgraph.nodes.find((item) => item.id === nodeId);
      if (n) {
        const { width, height } = getCanvasSize();
        transform.scale = Math.max(transform.scale, 0.85);
        transform.x = width / 2 - n.x * transform.scale;
        transform.y = height / 2 - n.y * transform.scale;
      }
      draw();
    },
    destroy: () => {
      destroyed = true;
      if (rafId) cancelAnimationFrame(rafId);
      resizeObserver.disconnect();
      canvas.removeEventListener("pointerdown", onPointerDown);
      canvas.removeEventListener("pointermove", onPointerMove);
      canvas.removeEventListener("pointerup", onPointerUp);
      canvas.removeEventListener("wheel", onWheel);
    },
  };
}

function renderTableMode(container, fullModel) {
  const host = container.querySelector("#graphTableHost");
  if (!host) return;

  const q = state.graphFilter.trim().toLowerCase();
  const filteredEdges = q
    ? fullModel.edges.filter((e) => `${e.source} ${e.target} ${e.reason}`.toLowerCase().includes(q))
    : fullModel.edges;

  const totalPages = Math.max(1, Math.ceil(filteredEdges.length / PAGE_SIZE));
  state.graphPage = Math.min(Math.max(1, state.graphPage), totalPages);
  const start = (state.graphPage - 1) * PAGE_SIZE;
  const slice = filteredEdges.slice(start, start + PAGE_SIZE);

  host.innerHTML = `
    <div style="display:flex; justify-content:space-between; align-items:center; padding:10px 16px; border-bottom:1px solid var(--glass-border-br); background:rgba(8,13,23,0.4);">
      <span class="muted tabular" style="font-size:12px;">
        ${filteredEdges.length > PAGE_SIZE ? `Showing ${start + 1}–${Math.min(start + slice.length, filteredEdges.length)} of ${filteredEdges.length} edges` : `${filteredEdges.length} co-occurrence edge${filteredEdges.length === 1 ? "" : "s"}`}
      </span>
      ${
        filteredEdges.length > PAGE_SIZE
          ? `
        <div class="toolbar-group">
          <button type="button" class="btn secondary btn-xs" id="grPrevBtn" ${state.graphPage <= 1 ? "disabled" : ""}>Prev</button>
          <button type="button" class="btn secondary btn-xs" id="grNextBtn" ${state.graphPage >= totalPages ? "disabled" : ""}>Next</button>
        </div>`
          : ""
      }
    </div>
    <div class="table-wrap">
      <table class="data-table">
        <thead>
          <tr>
            <th>Entity A</th>
            <th>Entity B</th>
            <th>Verified Connection Reason</th>
            <th>First Seen (UTC)</th>
            <th>Events</th>
          </tr>
        </thead>
        <tbody>
          ${
            slice.length
              ? slice
                  .map((e) => {
                    const ids = e.eventIds || [];
                    const chips = ids
                      .slice(0, 8)
                      .map((id) => `<button type="button" class="cite-link" data-gr-event="${id}">#${id}</button>`)
                      .join(" ");
                    const extra = ids.length > 8 ? ` <span class="muted">+${ids.length - 8} more</span>` : "";
                    return `
                      <tr>
                        <td class="mono" style="color:var(--text-primary);">${esc(e.source)}</td>
                        <td class="mono">${esc(e.target)}</td>
                        <td style="max-width:420px; font-size:12.5px; color:var(--text-secondary);">${esc(e.reason)}</td>
                        <td class="mono muted" style="font-size:12px; white-space:nowrap;">${esc(formatUtcShort(e.firstSeen))}</td>
                        <td>${chips}${extra}</td>
                      </tr>`;
                  })
                  .join("")
              : `<tr><td colspan="5"><div class="empty-state">${fullModel.edges.length ? "No co-occurrence edges match this filter." : "No co-occurrence edges yet."}</div></td></tr>`
          }
        </tbody>
      </table>
    </div>
  `;

  host.querySelector("#grPrevBtn")?.addEventListener("click", () => {
    state.graphPage -= 1;
    renderTableMode(container, fullModel);
  });
  host.querySelector("#grNextBtn")?.addEventListener("click", () => {
    state.graphPage += 1;
    renderTableMode(container, fullModel);
  });
  host.querySelectorAll("[data-gr-event]").forEach((btn) => {
    btn.addEventListener("click", () => {
      openContextDrawer("event", Number(btn.getAttribute("data-gr-event")));
    });
  });
}

export function renderGraphView(container) {
  destroyGraphController();

  if (!state.activeCase) {
    container.innerHTML = `
      <div class="panel">
        <div class="empty-state">
          <div class="empty-icon-ring">${icon("graph", 18)}</div>
          <h3 style="margin:0; color:var(--text-primary);">No Investigation Selected</h3>
          <p class="muted">Select an investigation to explore its verified entity co-occurrence network.</p>
          <button type="button" class="btn secondary btn-sm" id="grGoCasesBtn">${icon("cases", 14)} Browse Investigations</button>
        </div>
      </div>`;
    container.querySelector("#grGoCasesBtn")?.addEventListener("click", () => navigateTo("cases"));
    return;
  }

  const fullModel = buildFullModel(state.graph, state.timeline, state.findings);
  const mode = state.graphViewMode === "table" ? "table" : "graph";

  container.innerHTML = `
    <div class="panel">
      <div class="panel-header">
        <div class="panel-title-wrap">
          <h3 class="panel-title">${icon("graph", 15)} Chronological Entity Co-occurrence</h3>
          <p class="panel-subtitle">
            ${fullModel.nodes.length.toLocaleString()} unique entities · ${fullModel.edges.length.toLocaleString()} interconnected edges · Built strictly from verified case records (no external data).
          </p>
        </div>
        <div class="segmented" role="tablist" aria-label="Graph view mode">
          <button type="button" class="seg-btn ${mode === "graph" ? "active" : ""}" data-graph-mode="graph">Graph View</button>
          <button type="button" class="seg-btn ${mode === "table" ? "active" : ""}" data-graph-mode="table">Table View</button>
        </div>
      </div>

      <div class="panel-toolbar">
        <div class="toolbar-group" style="flex:1; min-width:240px;">
          <input id="graphSearchInput" class="input" style="flex:1; min-width:220px; max-width:440px;"
            placeholder="Filter entities (user:, host:, source:, ip:, process:)..." value="${esc(state.graphFilter)}" />
        </div>
        <div class="graph-legend" aria-label="Entity type color legend">
          ${LEGEND_ORDER.map((key) => {
            const t = getEntityStyle(key);
            return `<span class="legend-item"><span class="legend-dot" style="background:${t.color};"></span>${esc(t.label)}</span>`;
          }).join("")}
        </div>
      </div>

      ${
        mode === "graph"
          ? `
        <div class="panel-body">
          <div class="graph-layout">
            <div class="graph-canvas-wrap" id="graphCanvasHost"></div>
            <aside class="graph-inspector" id="graphInspectorHost" aria-label="Graph selection inspector"></aside>
          </div>
        </div>`
          : `<div id="graphTableHost"></div>`
      }
    </div>
  `;

  if (mode === "graph") {
    mountCanvasGraph(container, fullModel);
    renderInspector(container, fullModel);
  } else {
    renderTableMode(container, fullModel);
  }

  container.querySelectorAll("[data-graph-mode]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.graphViewMode = btn.getAttribute("data-graph-mode");
      renderGraphView(container);
    });
  });

  const searchInput = container.querySelector("#graphSearchInput");
  searchInput?.addEventListener("input", () => {
    state.graphFilter = searchInput.value;
    state.graphPage = 1;
    if (state.graphViewMode === "graph" && activeController) {
      activeController.applyFilter(state.graphFilter);
    } else if (state.graphViewMode === "table") {
      renderTableMode(container, fullModel);
    }
  });
}
