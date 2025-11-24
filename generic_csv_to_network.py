#!/usr/bin/env python3
import csv
import json
import re
import argparse
from collections import defaultdict, Counter, OrderedDict
from pathlib import Path

# --- Helper Functions ---

DISABLED_RE = re.compile(r"^\s*\[disabled\]\s*", re.IGNORECASE)

def strip_disabled(x: str) -> str:
    return DISABLED_RE.sub("", x or "").strip()

def is_disabled(x: str) -> bool:
    return bool(DISABLED_RE.search(x or ""))

def split_multi(v: str):
    if not v: return []
    # Split on semicolon or comma, common in many CSV exports
    parts = re.split(r"[;,]", v)
    return [p.strip() for p in parts if p.strip()]

def norm_token(tok: str) -> str:
    return (tok or "").strip().lower().replace("_", "-")

# --- HTML Template ---
# (Reusing the template from the original script for consistency)
HTML_TEMPLATE = """<!doctype html>
<html>
<head>
<meta charset="utf-8"/>
<title>Network Policies — Interactive Zones Map</title>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<link rel="preconnect" href="https://unpkg.com">
<style>
  html, body {{ height:100%; margin:0; font-family: Inter, system-ui, -apple-system, Segoe UI, Roboto, Arial; }}
  .app {{ display:flex; height:100%; }}
  .left {{ flex: 1 1 auto; position:relative; min-height: 500px; }}
  #cy {{ position:absolute; inset:0; background: #f9f9f9; }}
  #cy:empty::after {{ content: 'Loading graph...'; position: absolute; top: 50%; left: 50%; transform: translate(-50%, -50%); color: #999; font-size: 18px; }}
  .right {{ width: 400px; border-left:1px solid #ddd; padding:12px; overflow:auto; background:#fafafa; }}
  .toolbar {{ padding:10px 16px; border-bottom:2px solid #ddd; background:#fff; display:flex; gap:12px; align-items:center; flex-wrap:wrap; }}
  .legend {{ display:flex; align-items:center; gap:8px; }}
  .legend-item {{ display:flex; align-items:center; gap:6px; }}
  .legend span {{ display:inline-block; width:12px; height:12px; border-radius:3px; vertical-align:middle; }}
  .pill {{ display:inline-block; padding:3px 8px; border-radius:12px; background:#e3f2fd; margin:2px; font-size:12px; border:1px solid #90caf9; }}
  h2 {{ margin:12px 0 8px; font-size:17px; color:#2c3e50; border-bottom:2px solid #3498db; padding-bottom:4px; }}
  h3 {{ margin:12px 0 8px; font-size:14px; color:#34495e; font-weight:600; }}
  .small {{ color:#666; font-size:12px; line-height:1.4; }}
  .rule {{ background:#fff; border:1px solid #e0e0e0; border-radius:6px; padding:10px; margin:8px 0; box-shadow:0 1px 3px rgba(0,0,0,0.1); }}
  .muted {{ color:#999; }}
  .searchbox {{ flex:1; min-width:200px; }}
  input[type="text"] {{ width:100%; padding:8px 10px; border:1px solid #ccc; border-radius:6px; font-size:13px; }}
  .controls {{ display:flex; gap:12px; }}
  .controls label {{ margin:0; font-size:13px; cursor:pointer; }}
  select {{ padding:6px 10px; border:1px solid #ccc; border-radius:6px; font-size:13px; cursor:pointer; }}
  .info-box {{ background:#e8f5e9; border-left:4px solid {allow_color}; padding:10px; margin:10px 0; border-radius:4px; }}
  .warning-box {{ background:#fff3e0; border-left:4px solid #ff9800; padding:10px; margin:10px 0; border-radius:4px; }}
  .legend-row {{ display:flex; flex-wrap:wrap; align-items:center; gap:16px; width:100%; }}
</style>
</head>
<body>
<div class="toolbar">
  <div class="legend-row">
    <div class="legend">
      <div class="legend-item"><span style="background:{allow_color}"></span>Allow</div>
      <div class="legend-item"><span style="background:{deny_color}"></span>Deny</div>
      <div class="legend-item"><span style="background:{mix_color}"></span>Mixed</div>
    </div>
    <div class="controls">
      <label><input type="checkbox" id="filterAllow" checked> Show Allow</label>
      <label><input type="checkbox" id="filterDeny" checked> Show Deny</label>
      <label><input type="checkbox" id="labelsOn" checked> Labels</label>
    </div>
  </div>
  <div class="searchbox">
    <input id="search" type="text" placeholder="Search policies, zones...">
  </div>
  <div>
    <select id="layout">
      <option value="cose">Layout: Force-Directed</option>
      <option value="breadthfirst">Layout: Hierarchical</option>
      <option value="circle">Layout: Circle</option>
      <option value="grid">Layout: Grid</option>
    </select>
  </div>
</div>
<div class="app">
  <div class="left"><div id="cy"></div></div>
  <div class="right">
    <div id="panel">
      <h2>Network Security Overview</h2>
      <div class="info-box">
        <span class="small">
        • <strong>Zones</strong> = Network security boundaries<br>
        • <strong>Arrows</strong> = Traffic flow directions<br>
        • <strong>Thicker edges</strong> = More policies
        </span>
      </div>
      <h3>Summary</h3>
      <div id="summary"></div>
      <div class="small muted" style="margin-top:12px;">
        <strong>Tip:</strong> Click zones or edges to view detailed policy information
      </div>
    </div>
  </div>
</div>

<script src="https://unpkg.com/cytoscape@3.26.0/dist/cytoscape.min.js"></script>
<script>
const DATA = {data_json};

const zonePalette = {zone_palette_json};
const COLORS = {{
  allow: "{allow_color}",
  deny: "{deny_color}",
  mix: "{mix_color}",
}};

function zoneColor(name) {{
  if (zonePalette[name]) return zonePalette[name];
  const colors = [
    "#E3F2FD", "#FFF3E0", "#F3E5F5", "#E8F5E9", "#FFF9C4", 
    "#FCE4EC", "#E0F2F1", "#FBE9E7", "#F1F8E9", "#EDE7F6"
  ];
  let h=0; for (let i=0;i<name.length;i++) h=(h*31 + name.charCodeAt(i))>>>0;
  return colors[h % colors.length];
}}

function buildElements(DATA, allowOn=true, denyOn=true, showLabels=true) {{
  const sanitizeId = (name) => name.replace(/[^a-zA-Z0-9_-]/g, '_');
  
  const nodes = Array.from(new Set(Object.values(DATA.edges).flatMap(({{
    src_zone, dst_zone
  }}) => [src_zone, dst_zone]))).map(z => ({{
    data: {{ id: sanitizeId(z), label: z, type: 'zone' }},
    classes: 'zone-node'
  }}));

  const edges = [];
  for (const key of Object.keys(DATA.edges)) {{
    const e = DATA.edges[key];
    const allow = e.allow || 0, deny = e.deny || 0;
    if ((!allowOn && allow>0 && deny===0) || (!denyOn && deny>0 && allow===0)) continue;
    if ((!allowOn && !denyOn)) continue;

    let color = COLORS.mix;
    if (allow>0 && deny===0) color = COLORS.allow;
    else if (deny>0 && allow===0) color = COLORS.deny;

    const edgeWidth = Math.min(2 + Math.log(allow + deny + 1) * 2, 12);

    edges.push({{
      data: {{
        id: sanitizeId(key),
        source: sanitizeId(e.src_zone),
        target: sanitizeId(e.dst_zone),
        label: '',
        meta: e,
        edgeColor: color,
        width: edgeWidth,
        allowCount: allow,
        denyCount: deny
      }},
      classes: 'zone-edge'
    }});
  }}
  
  return [...nodes, ...edges];
}}

function renderSummary(DATA) {{
  const el = document.getElementById('summary');
  let allow=0, deny=0;
  for (const e of Object.values(DATA.edges)) {{ allow+=e.allow||0; deny+=e.deny||0; }}
  const zoneCount = new Set(Object.values(DATA.edges).flatMap(e => [e.src_zone, e.dst_zone])).size;
  el.innerHTML = `
    <div style="display:grid; grid-template-columns:1fr 1fr; gap:10px; margin:10px 0;">
      <div style="background:#fff; padding:10px; border-radius:6px; border:2px solid #e0e0e0;">
        <div class="small" style="color:#666;">Security Zones</div>
        <div style="font-size:24px; font-weight:bold; color:#2c3e50;">${{zoneCount}}</div>
      </div>
      <div style="background:#fff; padding:10px; border-radius:6px; border:2px solid #e0e0e0;">
        <div class="small" style="color:#666;">Zone Connections</div>
        <div style="font-size:24px; font-weight:bold; color:#2c3e50;">${{Object.keys(DATA.edges).length}}</div>
      </div>
      <div style="background:#e8f5e9; padding:10px; border-radius:6px; border:2px solid {allow_color};">
        <div class="small" style="color:#2e7d32;">Allow Policies</div>
        <div style="font-size:24px; font-weight:bold; color:{allow_color};">${{allow}}</div>
      </div>
      <div style="background:#ffebee; padding:10px; border-radius:6px; border:2px solid {deny_color};">
        <div class="small" style="color:#c62828;">Deny Policies</div>
        <div style="font-size:24px; font-weight:bold; color:{deny_color};">${{deny}}</div>
      </div>
    </div>
    <div class="small muted" style="margin-top:8px;">
      Total firewall policies: <strong>${{allow + deny}}</strong>
    </div>
  `;
}}

function renderPanelForEdge(meta) {{
  const p = document.getElementById('panel');
  const actionColor = meta.allow > 0 && meta.deny === 0 ? '{allow_color}' : 
                      meta.deny > 0 && meta.allow === 0 ? '{deny_color}' : '{mix_color}';
  
  const rules = meta.rules.slice(0,150).map(r => `
    <div class="rule">
      <div style="display:flex; justify-content:space-between; align-items:start; margin-bottom:6px;">
        <strong style="color:#2c3e50;">
          ${{r.name || '(unnamed policy)'}}
          ${{r.is_expanded ? '<span style="color:#ff9800; font-size:10px;"> ⚠ Multi-zone</span>' : ''}}
        </strong>
        <span class="pill" style="background:${{r.action === 'ALLOW' ? '#e8f5e9' : '#ffebee'}}; 
              color:${{r.action === 'ALLOW' ? '#2e7d32' : '#c62828'}}; 
              border:1px solid ${{r.action === 'ALLOW' ? '{allow_color}' : '{deny_color}'}};">
          ${{r.action}}
        </span>
      </div>
      <div class="small" style="margin:4px 0;">
        <strong>Source:</strong> ${{r.src_zone}}
      </div>
      <div class="small" style="margin:4px 0;">
        <strong>Destination:</strong> ${{r.dst_zone}}
      </div>
      ${{Object.entries(r.extra || {{}}).map(([k,v]) => `<div class="small" style="margin:4px 0;"><strong>${{k}}:</strong> ${{v}}</div>`).join('')}}
    </div>
  `).join('');
  
  p.innerHTML = `
    <h2 style="border-bottom-color:${{actionColor}};">${{meta.src_zone}} → ${{meta.dst_zone}}</h2>
    <div style="display:flex; gap:12px; margin:12px 0;">
      <div style="background:#e8f5e9; padding:8px 12px; border-radius:6px; border:2px solid {allow_color}; flex:1;">
        <div class="small">Allow Policies</div>
        <div style="font-size:20px; font-weight:bold; color:{allow_color};">${{meta.allow}}</div>
      </div>
      <div style="background:#ffebee; padding:8px 12px; border-radius:6px; border:2px solid {deny_color}; flex:1;">
        <div class="small">Deny Policies</div>
        <div style="font-size:20px; font-weight:bold; color:{deny_color};">${{meta.deny}}</div>
      </div>
    </div>
    <h3>Policy Details (${{meta.rules.length}} total)</h3>
    <div>${{rules}}</div>
    ${{meta.rules.length > 150 ? `<div class="warning-box small">Showing first 150 of ${{meta.rules.length}} policies</div>` : ''}}
  `;
}}

function renderPanelForZone(zoneName, DATA) {{
  const p = document.getElementById('panel');
  const touching = Object.values(DATA.edges).filter(e => e.src_zone===zoneName || e.dst_zone===zoneName);
  let allow=0, deny=0;
  const peerCounts = new Map();
  const inbound = [];
  const outbound = [];
  
  for (const e of touching) {{
    allow += e.allow; deny += e.deny;
    const peer = e.src_zone===zoneName ? e.dst_zone : e.src_zone;
    peerCounts.set(peer, (peerCounts.get(peer)||0) + e.allow + e.deny);
    
    if (e.dst_zone === zoneName) {{
      inbound.push({{ from: e.src_zone, allow: e.allow, deny: e.deny }});
    }} else {{
      outbound.push({{ to: e.dst_zone, allow: e.allow, deny: e.deny }});
    }}
  }}
  const peers = Array.from(peerCounts.entries()).sort((a,b)=>b[1]-a[1]).slice(0,12)
    .map(([k,v]) => `<span class="pill">${{k}}×${{v}}</span>`).join(' ');

  const inboundList = inbound.slice(0,10).map(i => `
    <div style="padding:4px 8px; background:#f5f5f5; margin:4px 0; border-radius:4px; border-left:3px solid ${{i.deny > 0 ? '{deny_color}' : '{allow_color}'}};">
      <strong>${{i.from}}</strong> → ${{zoneName}}: 
      <span style="color:{allow_color};">${{i.allow}} allow</span>
      ${{i.deny > 0 ? `<span style="color:{deny_color};"> / ${{i.deny}} deny</span>` : ''}}
    </div>
  `).join('');
  
  const outboundList = outbound.slice(0,10).map(o => `
    <div style="padding:4px 8px; background:#f5f5f5; margin:4px 0; border-radius:4px; border-left:3px solid ${{o.deny > 0 ? '{deny_color}' : '{allow_color}'}};">
      ${{zoneName}} → <strong>${{o.to}}</strong>: 
      <span style="color:{allow_color};">${{o.allow}} allow</span>
      ${{o.deny > 0 ? `<span style="color:{deny_color};"> / ${{o.deny}} deny</span>` : ''}}
    </div>
  `).join('');

  p.innerHTML = `
    <h2>Zone: ${{zoneName}}</h2>
    <div style="display:flex; gap:12px; margin:12px 0;">
      <div style="background:#fff; padding:10px; border-radius:6px; border:2px solid #e0e0e0; flex:1;">
        <div class="small">Total Policies</div>
        <div style="font-size:20px; font-weight:bold; color:#2c3e50;">${{allow + deny}}</div>
      </div>
      <div style="background:#e8f5e9; padding:10px; border-radius:6px; border:2px solid {allow_color}; flex:1;">
        <div class="small">Allow</div>
        <div style="font-size:20px; font-weight:bold; color:{allow_color};">${{allow}}</div>
      </div>
      <div style="background:#ffebee; padding:10px; border-radius:6px; border:2px solid {deny_color}; flex:1;">
        <div class="small">Deny</div>
        <div style="font-size:20px; font-weight:bold; color:{deny_color};">${{deny}}</div>
      </div>
    </div>
    
    <h3>Top peers</h3>
    <div>${{peers || '<span class="muted small">None</span>'}}</div>
    
    ${{inbound.length > 0 ? `
      <h3>Inbound Traffic (${{inbound.length}} connections)</h3>
      <div style="margin:8px 0; max-height:300px; overflow-y:auto;">${{inboundList}}</div>
    ` : ''}}
    
    ${{outbound.length > 0 ? `
      <h3>Outbound Traffic (${{outbound.length}} connections)</h3>
      <div style="margin:8px 0; max-height:300px; overflow-y:auto;">${{outboundList}}</div>
    ` : ''}}
  `;
}}

let cy = null;

function mount(allowOn=true, denyOn=true, showLabels=true) {{
  try {{
    const elements = buildElements(DATA, allowOn, denyOn, showLabels);
    
    if (cy) cy.destroy();
    cy = cytoscape({{
      container: document.getElementById('cy'),
      elements,
      layout: {{ 
        name: 'cose',
        animate: true,
        padding: 100,
        nodeRepulsion: 12000,
        idealEdgeLength: 250,
        edgeElasticity: 150,
        nestingFactor: 1.2,
        gravity: 0.8,
        numIter: 1500,
        initialTemp: 300,
        coolingFactor: 0.95,
        minTemp: 1.0,
        randomize: false
      }},
      wheelSensitivity: 0.15,
      minZoom: 0.2,
      maxZoom: 3,
      style: [
        {{ 
          selector: 'node.zone-node', 
          style: {{
            'label': 'data(label)',
            'text-valign': 'center',
            'text-halign': 'center',
            'font-size': 15,
            'font-weight': 'bold',
            'color': '#1a1a1a',
            'text-outline-width': 4,
            'text-outline-color': '#ffffff',
            'background-color': function(ele) {{ return zoneColor(ele.data('label')); }},
            'border-width': 4,
            'border-color': '#2c3e50',
            'width': 140,
            'height': 140,
            'text-wrap': 'wrap',
            'text-max-width': 130,
            'padding': 15,
            'shape': 'roundrectangle'
          }}
        }},
        {{ 
          selector: 'edge.zone-edge', 
          style: {{
            'width': function(ele) {{ 
              const w = ele.data('width') || 3;
              return Math.min(Math.max(w, 2), 12); 
            }},
            'line-color': 'data(edgeColor)',
            'target-arrow-color': 'data(edgeColor)',
            'target-arrow-shape': 'triangle',
            'arrow-scale': 2.5,
            'curve-style': 'bezier',
            'control-point-step-size': 100,
            'opacity': 0.85
          }}
        }},
        {{
          selector: 'node:selected',
          style: {{
            'border-width': 6,
            'border-color': '#3498db',
            'overlay-opacity': 0.3,
            'overlay-color': '#3498db'
          }}
        }},
        {{
          selector: 'edge:selected',
          style: {{
            'width': 8,
            'line-color': '#3498db',
            'target-arrow-color': '#3498db',
            'opacity': 1,
            'overlay-opacity': 0.3,
            'overlay-color': '#3498db',
            'z-index': 999
          }}
        }}
      ]
    }});
    
    cy.on('tap', 'edge', (evt) => {{
      const e = evt.target.data('meta');
      renderPanelForEdge(e);
    }});
    cy.on('tap', 'node', (evt) => {{
      const n = evt.target.data('label');
      renderPanelForZone(n, DATA);
    }});
  }} catch(err) {{
    console.error('Error mounting graph:', err);
    alert('Error rendering graph: ' + err.message);
  }}
}}

(function init() {{
  try {{
    const edges = {{}};
    for (const pair of DATA.pairs) {{
      const key = pair.src_zone + '||' + pair.dst_zone;
      edges[key] = pair;
    }}
    DATA.edges = edges;

    renderSummary(DATA);

    let allowOn = true, denyOn = true, labelsOn = true;
    mount(allowOn, denyOn, labelsOn);

    document.getElementById('filterAllow').addEventListener('change', (e)=>{{ allowOn = e.target.checked; mount(allowOn, denyOn, labelsOn); }});
    document.getElementById('filterDeny').addEventListener('change', (e)=>{{ denyOn = e.target.checked; mount(allowOn, denyOn, labelsOn); }});
    document.getElementById('labelsOn').addEventListener('change', (e)=>{{ labelsOn = e.target.checked; mount(allowOn, denyOn, labelsOn); }});
    document.getElementById('layout').addEventListener('change', (e)=>{{
      cy.layout({{ name: e.target.value, animate: true }}).run();
    }});

    document.getElementById('search').addEventListener('input', (e) => {{
      const q = e.target.value.trim().toLowerCase();
      const sel = cy.$('edge:selected');
      if (sel.length === 1) {{
        const meta = sel[0].data('meta');
        if (!q) return renderPanelForEdge(meta);
        const copy = Object.assign({{}}, meta);
        copy.rules = meta.rules.filter(r => {{
          const hay = [
            r.name, r.src_zone, r.dst_zone, 
            Object.values(r.extra || {{}}).join(' ')
          ].join(' ').toLowerCase();
          return hay.includes(q);
        }});
        renderPanelForEdge(copy);
      }}
    }});
    
  }} catch(err) {{
    console.error('Initialization error:', err);
    alert('Initialization error: ' + err.message);
  }}
}})();
</script>
</body>
</html>
"""

# --- Main Logic ---

def detect_delimiter(values: set) -> str:
    """
    Detects the most likely delimiter for multi-value fields.
    Uses a 'Token Overlap' algorithm: a character is a good delimiter if
    splitting by it results in tokens that exist as standalone values in the dataset.
    """
    # Potential delimiters: any non-alphanumeric character found in the values
    candidates = set()
    for v in values:
        for char in v:
            if not char.isalnum() and char not in [" ", "_", "-", "."]: # Exclude common name chars
                candidates.add(char)
    
    # Add standard delimiters just in case they weren't found but might be useful fallback
    candidates.update({";", ",", "|"})

    best_delimiter = None
    best_score = -1.0

    print(f"DEBUG: Analyzing {len(values)} unique values for delimiters. Candidates: {candidates}")

    for char in candidates:
        hits = 0
        total_splits = 0
        
        for val in values:
            if char in val:
                parts = [p.strip() for p in val.split(char) if p.strip()]
                if len(parts) > 1:
                    total_splits += 1
                    # Check if all parts exist as standalone values
                    # We relax this slightly: if MOST parts exist, it's a good sign.
                    # But for strict correctness, let's count how many parts exist.
                    valid_parts = sum(1 for p in parts if p in values)
                    if valid_parts == len(parts):
                        hits += 1
        
        # Score is the ratio of "fully valid split values" to "total values containing the char"
        # We also weight by the number of splits to prefer delimiters that actually do work.
        if total_splits > 0:
            score = (hits / total_splits) * (1 + (total_splits / len(values))) # Boost by frequency
        else:
            score = 0
            
        # print(f"DEBUG: Char '{char}' Score: {score:.4f} (Hits: {hits}, Splits: {total_splits})")

        if score > best_score:
            best_score = score
            best_delimiter = char
        elif score == best_score:
            # Tie-breaker: prefer standard delimiters
            if char in [";", ",", "|"] and best_delimiter not in [";", ",", "|"]:
                best_delimiter = char

    # Fallback: if no good score, check frequency of standard delimiters
    if best_score <= 0:
        print("DEBUG: No strong delimiter found by overlap. Checking frequency of standard delimiters.")
        counts = Counter()
        for val in values:
            for char in [";", ",", "|"]:
                if char in val:
                    counts[char] += 1
        if counts:
            best_delimiter = counts.most_common(1)[0][0]
        else:
            best_delimiter = ";" # Default default

    print(f"✅ Detected delimiter: '{best_delimiter}' (Score: {best_score:.4f})")
    return best_delimiter

def load_csv(csv_path: Path, src_col: str, dst_col: str, action_col: str = "Action", include_disabled=False):
    with csv_path.open("r", encoding="utf-8-sig", newline="") as f:
        sample = f.read(2048); f.seek(0)
        try:
            dialect = csv.Sniffer().sniff(sample, delimiters=",\t;")
        except csv.Error:
            dialect = csv.get_dialect("excel")
        r = csv.DictReader(f, dialect=dialect)

        # Validate columns
        headers = set(r.fieldnames or [])
        missing = []
        if src_col not in headers: missing.append(src_col)
        if dst_col not in headers: missing.append(dst_col)
        
        if missing:
            raise ValueError(f"CSV missing required columns: {', '.join(missing)}\nAvailable columns: {', '.join(sorted(headers))}")

        # Read all rows to memory
        rows = list(r)
        
        # Phase 1: Collect all values to detect delimiter
        all_zone_values = set()
        for row in rows:
            if src_col in row and row[src_col]: all_zone_values.add(row[src_col].strip())
            if dst_col in row and row[dst_col]: all_zone_values.add(row[dst_col].strip())
            
        delimiter = detect_delimiter(all_zone_values)

        zones = set()
        zone_pair = defaultdict(lambda: {
            "allow": 0, "deny": 0, "rules": []
        })

        for row in rows:
            # Check for disabled rules
            if not include_disabled:
                is_row_disabled = False
                for v in row.values():
                    if v and str(v).strip().lower().startswith("[disabled]"):
                        is_row_disabled = True
                        break
                if is_row_disabled:
                    continue

            # Extract Action
            action = "UNKNOWN"
            if action_col in row:
                action = norm_token(row[action_col])
            
            # Extract Zones
            sz_raw = (row.get(src_col) or "Unknown").strip() or "Unknown"
            dz_raw = (row.get(dst_col) or "Unknown").strip() or "Unknown"

            # Handle multi-zone policies using detected delimiter
            def split_val(v):
                if not v: return []
                parts = v.split(delimiter)
                return [p.strip() for p in parts if p.strip()]

            source_zones = split_val(sz_raw)
            dest_zones = split_val(dz_raw)

            # Handle empty or special cases
            if not source_zones: source_zones = ['Unknown']
            if not dest_zones: dest_zones = ['Unknown']

            # Add to set of all zones
            for z in source_zones: zones.add(z)
            for z in dest_zones: zones.add(z)

            # Create zone pairs
            for sz in source_zones:
                for dz in dest_zones:
                    k = (sz, dz)
                    st = zone_pair[k]
                    
                    if "allow" in action:
                        st["allow"] += 1
                    elif "deny" in action or "drop" in action or "block" in action:
                        st["deny"] += 1
                    else:
                        st["deny"] += 1

                    # Store rule details
                    extra = {k: v for k, v in row.items() if k not in [src_col, dst_col, action_col]}
                    
                    st["rules"].append({
                        "name": row.get("Name", "Rule"),
                        "src_zone": sz,
                        "dst_zone": dz,
                        "action": action.upper(),
                        "is_expanded": len(source_zones) > 1 or len(dest_zones) > 1,
                        "extra": extra
                    })

    return sorted(zones), zone_pair

def main():
    parser = argparse.ArgumentParser(description="Build interactive zones map from any Firewall CSV.")
    parser.add_argument("csv", type=Path, help="Path to the CSV file")
    parser.add_argument("--source", required=True, help="Column name for Source Zone")
    parser.add_argument("--destination", required=True, help="Column name for Destination Zone")
    parser.add_argument("--action", default="Action", help="Column name for Action (default: Action)")
    parser.add_argument("--outdir", type=Path, default=Path("web"), help="Output directory (default: web)")
    parser.add_argument("--include-disabled", action="store_true", help="Include disabled rules")
    
    args = parser.parse_args()

    try:
        zones, zone_pair = load_csv(args.csv, args.source, args.destination, args.action, args.include_disabled)
    except Exception as e:
        print(f"Error parsing CSV: {e}")
        return

    # Build pairs list for embedding
    pairs = []
    for (sz, dz), st in zone_pair.items():
        pairs.append({
            "id": f"{sz}__{dz}",
            "src_zone": sz,
            "dst_zone": dz,
            "allow": st["allow"],
            "deny": st["deny"],
            "rules": st["rules"],
        })

    data = {"zones": zones, "pairs": pairs}

    html_out = HTML_TEMPLATE.format(
        data_json=json.dumps(data),
        zone_palette_json=json.dumps({}),
        allow_color="#2E7D32",
        deny_color="#C62828",
        mix_color="#6A5ACD"
    )

    args.outdir.mkdir(parents=True, exist_ok=True)
    out_file = args.outdir / "index.html"
    out_file.write_text(html_out, encoding="utf-8")
    print(f"✅ Wrote {out_file} — open it in your browser.")

if __name__ == "__main__":
    main()
