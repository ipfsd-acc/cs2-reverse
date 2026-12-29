#!/usr/bin/env python3
"""cs2-reverse static site: index + HTML, one command.

    python site/build_site.py                     # index, then site into site/dist
    python site/build_site.py --index-only        # only site/data/* (debug)
    python site/build_site.py --synthetic 21125   # perf check without the database
    python site/build_site.py --embed --out site/preview   # offline page for previews

Two stages live in this file but stay strictly ordered:

    stage 1  index   database -> site/data/{manifest,index,bins}
    stage 2  render  site/data -> site/dist (HTML never touches the database)

So the HTML is always built from a finished index and never re-derives it.
"""

import argparse
import html
import json
import os
import re
import shutil
import sys
import time

ROW_HEIGHT = 26


def slugify(text):
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-") or "doc"


# ------------------------------------------------------------------- stage 1
RVA_KEYS = ("current_rva", "rva", "baseline_rva")


def load_db(path):
    with open(path, encoding="utf-8") as handle:
        data = json.load(handle)
    if isinstance(data, dict):
        for key in ("signatures", "functions", "entries"):
            if key in data:
                return data[key]
    return data


def normalise(raw):
    rva = ""
    for key in RVA_KEYS:
        if raw.get(key):
            rva = str(raw[key])
            break
    return {
        "name": str(raw.get("name") or raw.get("symbol") or raw.get("id") or "?"),
        "binary": str(raw.get("binary") or raw.get("module") or "unknown"),
        "rva": rva,
        "pattern": str(raw.get("pattern") or ""),
        "category": str(raw.get("category") or ""),
        "file": str(raw.get("reconstructed_file") or ""),
        "description": str(raw.get("description") or raw.get("explanation") or ""),
    }


def synthetic(count):
    names = ["AngleVectors", "CalculateWorldBones", "Spawn", "TickUpdate", "Raymarch",
             "ProcessEntityDeltaStream", "BuildRenderData", "EvaluateCondition"]
    binaries = ["client.dll", "server.dll", "engine2.dll", "particles.dll",
                "networksystem.dll", "tier0.dll", "vphysics2.dll", "pulse_system.dll"]
    return [normalise({
        "name": "%s_%d" % (names[i % len(names)], i),
        "binary": binaries[i % len(binaries)],
        "rva": "0x%08x" % (0x100000 + i * 16),
        "pattern": "48 89 5C 24 %02X 57 48 83 EC 20 E8 ?? ?? ?? ??",
        "category": "Test",
    }) for i in range(count)]


def slugify(text, fallback="unknown"):
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-") or fallback


def write_index(args):
    """stage 1: database -> site/data/{manifest,index,bins}"""
    started = time.time()
    if args.synthetic:
        rows = synthetic(args.synthetic)
    else:
        if not os.path.exists(args.db):
            print("database not found: %s" % args.db, file=sys.stderr)
            return None
        rows = [normalise(raw) for raw in load_db(args.db) if isinstance(raw, dict)]

    os.makedirs(args.data, exist_ok=True)
    os.makedirs(os.path.join(args.data, "bins"), exist_ok=True)

    chunks, index, counts = {}, [], {}
    for row in rows:
        index.append([row["name"], row["binary"], row["rva"]])
        counts[row["binary"]] = counts.get(row["binary"], 0) + 1
        chunks.setdefault(row["binary"], {})[row["rva"]] = {
            "p": row["pattern"], "c": row["category"], "f": row["file"], "d": row["description"],
        }

    manifest = {
        "generated": time.strftime("%Y-%m-%d %H:%M"),
        "build": args.build,
        "total": len(rows),
        "binaries": [{"name": name, "slug": slugify(name), "count": count}
                     for name, count in sorted(counts.items(), key=lambda item: (-item[1], item[0]))],
    }

    def dump(name, payload):
        path = os.path.join(args.data, name)
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, ensure_ascii=False, separators=(",", ":"))
        return os.path.getsize(path)

    size_index = dump("index.json", index)
    dump("manifest.json", manifest)
    for entry in manifest["binaries"]:
        dump(os.path.join("bins", entry["slug"] + ".json"), chunks[entry["name"]])

    print("index      : %d signatures in %d binaries, %.0f KB, %.2f s" % (
        len(rows), len(manifest["binaries"]), size_index / 1024, time.time() - started))
    return manifest


# ------------------------------------------------------------------ markdown
def inline(text):
    text = html.escape(text)
    text = re.sub(r"`([^`]+)`", r"<code>\1</code>", text)
    text = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", text)
    text = re.sub(r"(?<!\*)\*([^*]+)\*(?!\*)", r"<em>\1</em>", text)
    text = re.sub(r"\[([^\]]+)\]\(([^)]+)\)", r'<a href="\2">\1</a>', text)
    return text


def markdown_to_html(source):
    out, lines, index = [], source.splitlines(), 0
    while index < len(lines):
        line, stripped = lines[index], lines[index].strip()
        if stripped.startswith("```"):
            language = stripped[3:].strip()
            block, index = [], index + 1
            while index < len(lines) and not lines[index].strip().startswith("```"):
                block.append(lines[index])
                index += 1
            index += 1
            out.append("<pre><code>%s</code></pre>" % html.escape("\n".join(block)))
            continue
        if not stripped:
            index += 1
            continue
        match = re.match(r"^(#{1,6})\s+(.*)$", stripped)
        if match:
            level = len(match.group(1))
            out.append("<h%d>%s</h%d>" % (level, inline(match.group(2)), level))
            index += 1
            continue
        if re.match(r"^(-{3,}|\*{3,})$", stripped):
            out.append("<hr>")
            index += 1
            continue
        if stripped.startswith("|") and index + 1 < len(lines) and \
                re.match(r"^\|[\s:\-|]+\|$", lines[index + 1].strip()):
            header = [c.strip() for c in stripped.strip("|").split("|")]
            index += 2
            body = []
            while index < len(lines) and lines[index].strip().startswith("|"):
                body.append([c.strip() for c in lines[index].strip().strip("|").split("|")])
                index += 1
            out.append("<table><thead><tr>%s</tr></thead><tbody>%s</tbody></table>" % (
                "".join("<th>%s</th>" % inline(c) for c in header),
                "".join("<tr>%s</tr>" % "".join("<td>%s</td>" % inline(c) for c in row)
                        for row in body)))
            continue
        if stripped.startswith(">"):
            quoted = []
            while index < len(lines) and lines[index].strip().startswith(">"):
                quoted.append(lines[index].strip()[1:].strip())
                index += 1
            out.append("<blockquote>%s</blockquote>" % inline(" ".join(quoted)))
            continue
        if re.match(r"^([-*+]|\d+\.)\s+", stripped):
            ordered = bool(re.match(r"^\d+\.", stripped))
            items = []
            while index < len(lines) and re.match(r"^([-*+]|\d+\.)\s+", lines[index].strip()):
                items.append(re.sub(r"^([-*+]|\d+\.)\s+", "", lines[index].strip()))
                index += 1
            tag = "ol" if ordered else "ul"
            out.append("<%s>%s</%s>" % (tag, "".join("<li>%s</li>" % inline(i) for i in items), tag))
            continue
        paragraph = []
        while index < len(lines) and lines[index].strip() and \
                not lines[index].strip().startswith(("```", "#", "|", ">")) and \
                not re.match(r"^([-*+]|\d+\.)\s+", lines[index].strip()):
            paragraph.append(lines[index].strip())
            index += 1
        out.append("<p>%s</p>" % inline(" ".join(paragraph)))
    return "\n".join(out)


def doc_title(source, fallback):
    for line in source.splitlines():
        if line.startswith("# "):
            return line[2:].strip()
    return fallback


# ---------------------------------------------------------------------- css
STYLE = """
:root{--bg:#0d1117;--panel:#131920;--line:#212a34;--text:#c6d0dc;--dim:#78838f;--accent:#4d9fd6}
*{box-sizing:border-box;scrollbar-width:thin;scrollbar-color:#2b3644 transparent}
::-webkit-scrollbar{width:10px;height:10px}
::-webkit-scrollbar-track{background:transparent}
::-webkit-scrollbar-thumb{background:#2b3644;border-radius:5px;border:2px solid var(--bg)}
::-webkit-scrollbar-thumb:hover{background:#3a4757}
::-webkit-scrollbar-corner{background:transparent}
html,body{height:100%;margin:0}
body{background:var(--bg);color:var(--text);display:flex;flex-direction:column;overflow:hidden;
  font:13.5px/1.5 -apple-system,Segoe UI,Roboto,sans-serif}
a{color:var(--accent);text-decoration:none}
a:hover{text-decoration:underline}
header{flex:0 0 auto;display:flex;align-items:center;gap:14px;padding:9px 14px;border-bottom:1px solid var(--line)}
header .title{font-size:13px;font-weight:600;letter-spacing:.2px;white-space:nowrap}
header .title span{color:var(--dim);font-weight:400}
header .count{color:var(--dim);font-size:12px;font-family:ui-monospace,Consolas,monospace;white-space:nowrap}
header .count b{color:var(--text);font-weight:600}
header input{flex:1 1 auto;min-width:120px;background:var(--panel);border:1px solid var(--line);
  border-radius:3px;color:var(--text);padding:5px 9px;font:12.5px ui-monospace,Consolas,monospace;outline:none}
header input:focus{border-color:var(--accent)}
nav{flex:0 0 auto;display:flex;gap:1px;padding:0 14px;border-bottom:1px solid var(--line)}
nav button{background:none;border:0;border-bottom:2px solid transparent;color:var(--dim);
  padding:8px 11px;font:12.5px inherit;cursor:pointer}
nav button[aria-selected=true]{color:var(--text);border-bottom-color:var(--accent)}
#chips{flex:0 0 auto;display:flex;gap:5px;overflow-x:auto;overflow-y:hidden;padding:7px 14px;
  border-bottom:1px solid var(--line)}
#chips::-webkit-scrollbar{height:8px}
#chips button{flex:0 0 auto;background:var(--panel);border:1px solid var(--line);border-radius:3px;
  color:var(--dim);padding:3px 8px;font:11.5px ui-monospace,Consolas,monospace;cursor:pointer}
#chips button[aria-pressed=true]{border-color:var(--accent);color:var(--text)}
#chips button b{color:var(--text);font-weight:600;margin-left:5px}
#body{flex:1 1 auto;min-height:0;display:grid;grid-template-columns:minmax(0,1fr) 380px}
#body.single{grid-template-columns:minmax(0,1fr)}
#body.single #listwrap,#body.single #detail{display:none}
#listwrap{overflow-y:auto;overflow-x:hidden;min-width:0;position:relative}
#spacer{position:relative;width:100%}
.row{position:absolute;left:0;right:0;height:26px;display:flex;align-items:center;gap:8px;
  padding:0 14px;border-bottom:1px solid #1a222b;cursor:pointer;overflow:hidden}
.row:hover{background:var(--panel)}
.row[aria-selected=true]{background:#16212b;box-shadow:inset 2px 0 0 var(--accent)}
.row .name{flex:1 1 auto;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;
  font-family:ui-monospace,Consolas,monospace;font-size:12.5px}
.row .bin{flex:0 0 auto;width:150px;text-align:right;color:var(--dim);font-size:11.5px;
  font-family:ui-monospace,Consolas,monospace;overflow:hidden;text-overflow:ellipsis}
.row .rva{flex:0 0 auto;width:82px;text-align:right;color:#5d6a78;font-size:11.5px;
  font-family:ui-monospace,Consolas,monospace}
#detail{border-left:1px solid var(--line);overflow-y:auto;overflow-x:hidden;padding:14px 16px;
  background:#10161d;min-width:0}
#detail h2{font:13.5px ui-monospace,Consolas,monospace;margin:0 0 3px;word-break:break-word}
#detail .meta{color:var(--dim);font-size:11.5px;font-family:ui-monospace,Consolas,monospace;
  margin-bottom:12px;word-break:break-word}
#detail .label{font-size:10.5px;letter-spacing:.8px;text-transform:uppercase;color:var(--dim);margin:14px 0 5px}
#detail .pattern{background:#0a0f14;border:1px solid var(--line);border-radius:3px;padding:8px 9px;
  font:11.5px/1.7 ui-monospace,Consolas,monospace;color:#94c9ea;word-break:break-all}
#detail p{font-size:12.5px;color:#a7b3c0;margin:0;word-break:break-word}
#detail button{background:var(--panel);border:1px solid var(--line);border-radius:3px;color:var(--text);
  font:11.5px ui-monospace,Consolas,monospace;padding:3px 8px;cursor:pointer;margin-top:7px}
#detail button:hover{border-color:var(--accent)}
.pane{display:none;overflow-y:auto;overflow-x:hidden;padding:16px 18px 28px;min-width:0}
.pane.on{display:block}
#body.single .pane.on{grid-column:1}
table{border-collapse:collapse;width:100%;font-size:12.5px}
th,td{border-bottom:1px solid var(--line);padding:5px 8px;text-align:left;vertical-align:top}
th{color:var(--dim);font-weight:600;font-size:11px;letter-spacing:.5px;text-transform:uppercase}
.mono{font-family:ui-monospace,Consolas,monospace}
.doclist{display:grid;grid-template-columns:repeat(auto-fill,minmax(260px,1fr));gap:9px;align-content:start}
.doclist a{display:block;background:var(--panel);border:1px solid var(--line);border-radius:4px;
  padding:10px 12px;color:var(--text)}
.doclist a:hover{border-color:var(--accent);text-decoration:none}
.doclist .sub{color:var(--dim);font-size:11px;font-family:ui-monospace,Consolas,monospace;margin-top:5px}
.empty{padding:28px 4px;color:var(--dim)}
article{max-width:880px;margin:0 auto}
article h1{font-size:20px;margin:0 0 14px}
article h2{font-size:16px;margin:24px 0 8px;border-bottom:1px solid var(--line);padding-bottom:5px}
article h3{font-size:14px;margin:18px 0 6px}
article p,article li{color:#aab6c3}
article pre{background:#0a0f14;border:1px solid var(--line);border-radius:3px;padding:10px;
  overflow-x:auto;font:12px/1.6 ui-monospace,Consolas,monospace;color:#94c9ea}
article :not(pre)>code{background:#18202a;border-radius:3px;padding:1px 4px;font-size:12px;color:#94c9ea}
article table{margin:10px 0}
article blockquote{border-left:2px solid var(--line);margin:10px 0;padding:1px 11px;color:var(--dim)}
article a.back{display:inline-block;margin-bottom:10px;font-size:12px;color:var(--dim)}
footer{flex:0 0 auto;border-top:1px solid var(--line);padding:4px 14px;color:#3d4854;font-size:11px;
  font-family:ui-monospace,Consolas,monospace}
"""

APP = """
<header>
  <div class="title">cs2-reverse <span>signatures</span></div>
  <div class="count" id="count"></div>
  <input id="q" type="search" placeholder="search name, binary, rva" autocomplete="off" spellcheck="false">
</header>
<nav>
  <button id="t-sigs" aria-selected="true">Signatures</button>
  <button id="t-docs" aria-selected="false">Documentation</button>
  <button id="t-sims" aria-selected="false">Simulators</button>
</nav>
<div id="chips"></div>
<div id="body">
  <div id="listwrap"><div id="spacer"></div></div>
  <aside id="detail"><div class="empty">Select a function.</div></aside>
  <div class="pane" id="pane-docs"><div class="empty">Loading…</div></div>
  <div class="pane" id="pane-sims"><div class="empty">Loading…</div></div>
</div>
<footer id="foot"></footer>
"""

SCRIPT = r"""
(function(){
  "use strict";
  var ROW = %(row)d;
  var byId = function(id){ return document.getElementById(id); };
  var listwrap = byId("listwrap"), spacer = byId("spacer"), detail = byId("detail"),
      q = byId("q"), count = byId("count"), chips = byId("chips"), body = byId("body"),
      paneDocs = byId("pane-docs"), paneSims = byId("pane-sims"), foot = byId("foot");
  var rows = [], keys = [], visible = [], selected = -1, activeBinary = null, tab = "sigs";
  var cache = {};

  function fmt(n){ return n.toLocaleString("ru-RU"); }
  function esc(text){
    return String(text).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;");
  }
  function getJson(url){
    if (cache[url]) return Promise.resolve(cache[url]);
    var inline = window.__DATA__ && window.__DATA__[url];
    if (inline){ cache[url] = inline; return Promise.resolve(inline); }
    return fetch(url).then(function(r){ return r.json(); })
                    .then(function(j){ cache[url] = j; return j; });
  }

  function drawList(){
    var height = listwrap.clientHeight, top = listwrap.scrollTop;
    var first = Math.max(0, Math.floor(top / ROW) - 3);
    var last = Math.min(visible.length, first + Math.ceil(height / ROW) + 6);
    var html = [];
    for (var i = first; i < last; i++){
      var r = visible[i];
      html.push('<div class="row" data-i="' + i + '"' + (i === selected ? ' aria-selected="true"' : '') +
        ' style="top:' + (i * ROW) + 'px">' +
        '<span class="name">' + esc(r.n) + '</span>' +
        '<span class="bin">' + esc(r.b) + '</span>' +
        '<span class="rva">' + esc(r.r) + '</span></div>');
    }
    spacer.style.height = (visible.length * ROW) + "px";
    spacer.innerHTML = html.length ? html.join("") :
      '<div class="empty" style="position:absolute;top:12px">nothing matches</div>';
  }

  function filter(){
    var needle = q.value.trim().toLowerCase();
    visible = [];
    for (var i = 0; i < rows.length; i++){
      if (activeBinary !== null && rows[i].b !== activeBinary) continue;
      if (needle && keys[i].indexOf(needle) === -1) continue;
      visible.push(rows[i]);
    }
    selected = -1;
    listwrap.scrollTop = 0;
    drawList();
    count.innerHTML = "<b>" + fmt(visible.length) + "</b> / " + fmt(rows.length);
  }

  function openRow(row){
    detail.innerHTML = '<div class="empty">Loading…</div>';
    getJson("data/bins/" + row.s + ".json").then(function(chunk){
      var info = chunk[row.r] || {};
      var out = ["<h2>" + esc(row.n) + "</h2>",
                 '<div class="meta">' + esc(row.b) + " &middot; " + esc(row.r) +
                 (info.c ? " &middot; " + esc(info.c) : "") + "</div>"];
      out.push('<div class="label">pattern</div>');
      if (info.p){
        out.push('<div class="pattern" id="pat">' + esc(info.p) + "</div>");
        out.push('<button id="copy">copy</button>');
      } else {
        out.push('<div class="pattern">not stored</div>');
      }
      if (info.d) out.push('<div class="label">description</div><p>' + esc(info.d) + "</p>");
      if (info.f) out.push('<div class="label">reconstructed file</div><p class="mono">' + esc(info.f) + "</p>");
      detail.innerHTML = out.join("");
      detail.scrollTop = 0;
      var copy = byId("copy");
      if (copy) copy.onclick = function(){
        var pat = byId("pat");
        if (navigator.clipboard && pat) navigator.clipboard.writeText(pat.textContent);
        copy.textContent = "copied";
        setTimeout(function(){ copy.textContent = "copy"; }, 1000);
      };
    });
  }

  listwrap.addEventListener("scroll", drawList, {passive:true});
  spacer.addEventListener("click", function(event){
    var row = event.target.closest(".row");
    if (!row) return;
    selected = parseInt(row.getAttribute("data-i"), 10);
    drawList();
    openRow(visible[selected]);
  });
  q.addEventListener("input", filter);
  window.addEventListener("keydown", function(event){
    if (event.key === "/" && document.activeElement !== q){ event.preventDefault(); q.focus(); return; }
    if (tab !== "sigs") return;
    if (event.key === "ArrowDown" || event.key === "ArrowUp"){
      if (!visible.length) return;
      event.preventDefault();
      selected = Math.max(0, Math.min(visible.length - 1,
        selected + (event.key === "ArrowDown" ? 1 : -1)));
      var target = selected * ROW;
      if (target < listwrap.scrollTop) listwrap.scrollTop = target;
      if (target + ROW > listwrap.scrollTop + listwrap.clientHeight)
        listwrap.scrollTop = target + ROW - listwrap.clientHeight;
      drawList();
      openRow(visible[selected]);
    }
  });

  function showTab(name){
    tab = name;
    byId("t-sigs").setAttribute("aria-selected", name === "sigs");
    byId("t-docs").setAttribute("aria-selected", name === "docs");
    byId("t-sims").setAttribute("aria-selected", name === "sims");
    body.classList.toggle("single", name !== "sigs");
    chips.style.display = name === "sigs" ? "" : "none";
    paneDocs.classList.toggle("on", name === "docs");
    paneSims.classList.toggle("on", name === "sims");
    if (name === "docs" && !paneDocs.dataset.done) loadDocs();
    if (name === "sims" && !paneSims.dataset.done) loadSims();
  }
  byId("t-sigs").onclick = function(){ showTab("sigs"); };
  byId("t-docs").onclick = function(){ showTab("docs"); };
  byId("t-sims").onclick = function(){ showTab("sims"); };

  function loadDocs(){
    paneDocs.dataset.done = "1";
    getJson("data/docs.json").then(function(docs){
      paneDocs.innerHTML = docs.length
        ? '<div class="doclist">' + docs.map(function(d){
            return '<a href="' + d.href + '"><strong>' + esc(d.title) + '</strong>' +
                   '<div class="sub">' + esc(d.file) + '</div></a>'; }).join("") + '</div>'
        : '<div class="empty">no documents</div>';
    });
  }
  function loadSims(){
    paneSims.dataset.done = "1";
    getJson("data/sims.json").then(function(sims){
      paneSims.innerHTML = sims.length
        ? "<table><thead><tr><th>simulator</th><th>build script</th><th>lines</th></tr></thead><tbody>" +
          sims.map(function(s){
            return '<tr><td class="mono">' + esc(s.file) + '</td><td class="mono">' +
                   esc(s.build || "—") + "</td><td>" + s.lines + "</td></tr>"; }).join("") +
          "</tbody></table>"
        : '<div class="empty">no simulators</div>';
    });
  }

  getJson("data/manifest.json").then(function(manifest){
    foot.textContent = "build " + manifest.build + " · " + manifest.generated +
                       " · " + manifest.total + " signatures";
    var slugs = {}, chipsHtml = ['<button data-bin="" aria-pressed="true">all<b>' +
                                 fmt(manifest.total) + "</b></button>"];
    manifest.binaries.forEach(function(b){
      slugs[b.name] = b.slug;
      chipsHtml.push('<button data-bin="' + esc(b.name) + '" aria-pressed="false">' +
                     esc(b.name) + "<b>" + fmt(b.count) + "</b></button>");
    });
    chips.innerHTML = chipsHtml.join("");
    chips.addEventListener("click", function(event){
      var button = event.target.closest("button");
      if (!button) return;
      var value = button.getAttribute("data-bin");
      activeBinary = value || null;
      Array.prototype.forEach.call(chips.children, function(child){
        child.setAttribute("aria-pressed", child === button ? "true" : "false");
      });
      filter();
    });
    return getJson("data/index.json").then(function(index){ return {manifest: manifest, index: index}; });
  }).then(function(bundle){
    var slugs = {};
    bundle.manifest.binaries.forEach(function(b){ slugs[b.name] = b.slug; });
    for (var i = 0; i < bundle.index.length; i++){
      var r = bundle.index[i];
      rows.push({n: r[0], b: r[1], r: r[2], s: slugs[r[1]] || "unknown"});
      keys.push((r[0] + " " + r[1] + " " + r[2]).toLowerCase());
    }
    filter();
  });
})();
""" % {"row": ROW_HEIGHT}


def page(title, body, script=""):
    return """<!doctype html>
<html lang="ru"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>%s</title>
<style>%s</style>
</head><body>
%s
%s
</body></html>
""" % (html.escape(title), STYLE, body, script)


def build(args):
    data_dir = args.data
    manifest_path = os.path.join(data_dir, "manifest.json")
    if not os.path.exists(manifest_path):
        print("no index at %s -- run site/build_index.py first" % manifest_path, file=sys.stderr)
        return 1
    manifest = json.load(open(manifest_path, encoding="utf-8"))

    out = args.out
    if os.path.isdir(out) and not args.keep:
        shutil.rmtree(out)
    os.makedirs(os.path.join(out, "data", "bins"), exist_ok=True)
    os.makedirs(os.path.join(out, "docs"), exist_ok=True)

    for name in ("manifest.json", "index.json"):
        shutil.copy(os.path.join(data_dir, name), os.path.join(out, "data", name))
    for entry in manifest["binaries"]:
        source = os.path.join(data_dir, "bins", entry["slug"] + ".json")
        if os.path.exists(source):
            shutil.copy(source, os.path.join(out, "data", "bins", entry["slug"] + ".json"))

    docs = []
    if os.path.isdir(args.docs):
        for name in sorted(os.listdir(args.docs)):
            if not name.endswith(".md"):
                continue
            source = open(os.path.join(args.docs, name), encoding="utf-8", errors="replace").read()
            title = doc_title(source, name)
            slug = slugify(name[:-3], "doc")
            body = '<article><a class="back" href="../index.html">&#8592; back</a>%s</article>' % \
                   markdown_to_html(source)
            with open(os.path.join(out, "docs", slug + ".html"), "w", encoding="utf-8") as handle:
                handle.write(page(title, body))
            docs.append({"title": title, "file": name, "href": "docs/%s.html" % slug})

    sims = []
    if os.path.isdir(args.sims):
        builds = [n for n in os.listdir(args.sims) if n.endswith(".bat")]
        for name in sorted(os.listdir(args.sims)):
            if not name.endswith(".cpp"):
                continue
            stem = name[:-4]
            key = stem.split("_")[-2] if stem.count("_") > 2 else stem.split("_")[-1]
            script = next((b for b in builds if key and key in b), "")
            with open(os.path.join(args.sims, name), encoding="utf-8", errors="replace") as handle:
                lines = sum(1 for _ in handle)
            sims.append({"file": name, "build": script, "lines": lines})

    with open(os.path.join(out, "data", "docs.json"), "w", encoding="utf-8") as handle:
        json.dump(docs, handle, ensure_ascii=False, separators=(",", ":"))
    with open(os.path.join(out, "data", "sims.json"), "w", encoding="utf-8") as handle:
        json.dump(sims, handle, ensure_ascii=False, separators=(",", ":"))

    payload = {}
    if args.embed:
        payload["data/manifest.json"] = manifest
        payload["data/index.json"] = json.load(open(os.path.join(data_dir, "index.json"), encoding="utf-8"))
        payload["data/docs.json"] = docs
        payload["data/sims.json"] = sims
        for entry in manifest["binaries"]:
            path = os.path.join(data_dir, "bins", entry["slug"] + ".json")
            if os.path.exists(path):
                payload["data/bins/%s.json" % entry["slug"]] = json.load(open(path, encoding="utf-8"))
    js = "<script>window.__DATA__=%s;%s</script>" % (
        json.dumps(payload, ensure_ascii=False, separators=(",", ":")) if payload else "{}", SCRIPT)
    with open(os.path.join(out, "index.html"), "w", encoding="utf-8") as handle:
        handle.write(page("cs2-reverse signatures", APP, js))

    index_size = os.path.getsize(os.path.join(out, "data", "index.json"))
    print("signatures : %d in %d binaries" % (manifest["total"], len(manifest["binaries"])))
    print("docs       : %d" % len(docs))
    print("simulators : %d" % len(sims))
    page_size = os.path.getsize(os.path.join(out, "index.html"))
    print("index.html : %.1f KB %s" % (
        page_size / 1024,
        "(data embedded)" if payload else "+ index.json %.0f KB on demand" % (index_size / 1024)))
    if page_size > 2 * 1024 * 1024:
        print("warning    : embedded page is %.1f MB -- --embed is meant for previews only, "
              "ship the build without it" % (page_size / (1024 * 1024)), file=sys.stderr)
    return 0


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--db", default="data/function_signatures.json")
    parser.add_argument("--data", default="site/data")
    parser.add_argument("--docs", default="docs")
    parser.add_argument("--sims", default="docs/simulators")
    parser.add_argument("--out", default="site/dist")
    parser.add_argument("--build", default="unknown")
    parser.add_argument("--synthetic", type=int, default=0, help="N fake rows, no database")
    parser.add_argument("--index-only", action="store_true", help="stage 1 only")
    parser.add_argument("--no-index", action="store_true", help="stage 2 on an existing index")
    parser.add_argument("--embed", action="store_true", help="inline data (offline/preview)")
    parser.add_argument("--keep", action="store_true", help="do not wipe the output directory")
    args = parser.parse_args()

    manifest = None
    if not args.no_index:
        manifest = write_index(args)
        if manifest is None:
            return 1
    if args.index_only:
        return 0
    return build(args)


if __name__ == "__main__":
    sys.exit(main())
