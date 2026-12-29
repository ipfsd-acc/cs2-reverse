#!/usr/bin/env python3
"""Build a small, fast static site from the signature database.

    python site/build_site.py                    # -> site/dist
    python site/build_site.py --out public       # custom output
    python site/build_site.py --synthetic 21125  # perf test without a big DB
    python site/build_site.py --repo https://github.com/u/r

Design goals, in order:
  1. open instantly on a phone or a 2015 laptop;
  2. no CDN, no framework, no build step beyond this file;
  3. one HTTP request gets you a working page; the rest loads on demand.

How that is achieved:
  * one HTML file with inline CSS and JS -- nothing to block first paint;
  * data/index.json holds only [name, binary, rva] triples, so search runs in
    memory over ~21k strings instead of parsing a 66 MB blob;
  * full rows (pattern, description) live in data/bins/<binary>.json and are
    fetched only when a row is opened;
  * the list is virtualised: 40 rows in the DOM no matter how many are filtered.

Output:
  index.html                  the whole application
  data/manifest.json          counts and the binary table
  data/index.json             search index
  data/bins/<slug>.json       per-binary details
  data/docs.json              documentation and simulator tables
  docs/<slug>.html            rendered markdown
"""

import argparse
import html
import json
import os
import re
import sys
import time

ROW_KEYS_RVA = ("current_rva", "rva", "baseline_rva")


def read_signatures(path):
    with open(path, encoding="utf-8") as handle:
        data = json.load(handle)
    if isinstance(data, dict):
        for key in ("signatures", "functions", "entries"):
            if key in data:
                data = data[key]
                break
    rows = []
    for raw in data:
        if not isinstance(raw, dict):
            continue
        rva = ""
        for key in ROW_KEYS_RVA:
            if raw.get(key):
                rva = str(raw[key])
                break
        rows.append({
            "name": str(raw.get("name") or raw.get("symbol") or raw.get("id") or "?"),
            "binary": str(raw.get("binary") or raw.get("module") or "unknown"),
            "rva": rva,
            "pattern": str(raw.get("pattern") or ""),
            "category": str(raw.get("category") or ""),
            "file": str(raw.get("reconstructed_file") or ""),
            "description": str(raw.get("description") or raw.get("explanation") or ""),
        })
    return rows


def synthetic_rows(count):
    names = ["AngleVectors", "CalculateWorldBones", "Spawn", "TickUpdate", "Raymarch",
             "ProcessEntityDeltaStream", "BuildRenderData", "EvaluateCondition"]
    binaries = ["client.dll", "server.dll", "engine2.dll", "particles.dll",
                "networksystem.dll", "tier0.dll", "vphysics2.dll", "pulse_system.dll"]
    rows = []
    for i in range(count):
        rows.append({
            "name": "%s_%d" % (names[i % len(names)], i),
            "binary": binaries[i % len(binaries)],
            "rva": "0x%08x" % (0x100000 + i * 16),
            "pattern": "48 89 5C 24 %02X 57 48 83 EC 20 E8 ?? ?? ?? ?? 48 8B F9" % (i % 256),
            "category": "Test",
            "file": "",
            "description": "Synthetic row for a load test.",
        })
    return rows


def slugify(text):
    slug = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    return slug or "doc"


# --------------------------------------------------------------------- markdown
def inline(text):
    text = html.escape(text)
    text = re.sub(r"`([^`]+)`", r"<code>\1</code>", text)
    text = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", text)
    text = re.sub(r"(?<!\*)\*([^*]+)\*(?!\*)", r"<em>\1</em>", text)
    text = re.sub(r"\[([^\]]+)\]\(([^)]+)\)", r'<a href="\2">\1</a>', text)
    return text


def markdown_to_html(source):
    """Deliberately small: headings, code, tables, lists, quotes, rules."""
    out, lines, index = [], source.splitlines(), 0
    while index < len(lines):
        line = lines[index]
        stripped = line.strip()

        if stripped.startswith("```"):
            language = stripped[3:].strip()
            block, index = [], index + 1
            while index < len(lines) and not lines[index].strip().startswith("```"):
                block.append(lines[index])
                index += 1
            index += 1
            out.append('<pre class="code"%s><code>%s</code></pre>' % (
                ' data-lang="%s"' % html.escape(language) if language else "",
                html.escape("\n".join(block))))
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
            header = [cell.strip() for cell in stripped.strip("|").split("|")]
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


# ------------------------------------------------------------------------- html
STYLE = """
:root{--bg:#0d1117;--panel:#141a21;--line:#232c36;--text:#c8d3df;--dim:#7c8896;--accent:#4d9fd6}
*{box-sizing:border-box}
html,body{margin:0;height:100%}
body{background:var(--bg);color:var(--text);font:14px/1.5 -apple-system,Segoe UI,Roboto,sans-serif}
a{color:var(--accent);text-decoration:none}
a:hover{text-decoration:underline}
code,pre,.mono{font-family:ui-monospace,Consolas,monospace}
header{position:sticky;top:0;z-index:5;background:var(--bg);border-bottom:1px solid var(--line);
  padding:10px 16px;display:flex;flex-wrap:wrap;gap:12px;align-items:center}
h1{font-size:15px;font-weight:600;margin:0;letter-spacing:.3px}
h1 span{color:var(--dim);font-weight:400}
.stats{color:var(--dim);font-size:12px}
.stats b{color:var(--text);font-weight:600}
input[type=search]{flex:1 1 260px;min-width:180px;background:var(--panel);border:1px solid var(--line);
  border-radius:4px;color:var(--text);padding:7px 10px;font:13px ui-monospace,monospace;outline:none}
input[type=search]:focus{border-color:var(--accent)}
nav{display:flex;gap:2px;padding:0 16px;border-bottom:1px solid var(--line);background:var(--bg);
  position:sticky;top:49px;z-index:4}
nav button{background:none;border:0;border-bottom:2px solid transparent;color:var(--dim);
  padding:9px 12px;font:13px inherit;cursor:pointer}
nav button[aria-selected=true]{color:var(--text);border-bottom-color:var(--accent)}
.filters{display:flex;gap:6px;overflow-x:auto;padding:8px 16px;border-bottom:1px solid var(--line);
  scrollbar-width:thin}
.filters button{background:var(--panel);border:1px solid var(--line);border-radius:3px;color:var(--dim);
  padding:4px 8px;font:12px ui-monospace,monospace;cursor:pointer;white-space:nowrap}
.filters button[aria-pressed=true]{border-color:var(--accent);color:var(--text)}
.filters button b{color:var(--text);font-weight:600;margin-left:4px}
main{display:grid;grid-template-columns:minmax(0,1fr) 420px;height:calc(100vh - 100px)}
@media (max-width:900px){main{grid-template-columns:1fr;height:auto}
  #detail{position:fixed;inset:auto 0 0 0;max-height:60vh;border-top:1px solid var(--accent)}}
#list{overflow:auto;position:relative;contain:strict}
#spacer{position:relative;width:100%}
.row{position:absolute;left:0;right:0;height:28px;display:flex;align-items:center;gap:10px;
  padding:0 16px;border-bottom:1px solid #1b232c;cursor:pointer;white-space:nowrap}
.row:hover{background:var(--panel)}
.row[aria-selected=true]{background:#17222c;box-shadow:inset 2px 0 0 var(--accent)}
.row .name{flex:1 1 auto;overflow:hidden;text-overflow:ellipsis;font-family:ui-monospace,monospace}
.row .bin{flex:0 0 auto;color:var(--dim);font-size:12px;font-family:ui-monospace,monospace}
.row .rva{flex:0 0 auto;color:var(--dim);font-size:12px;font-family:ui-monospace,monospace}
#detail{border-left:1px solid var(--line);overflow:auto;padding:16px 18px;background:#10161d}
#detail h2{font-size:15px;margin:0 0 4px;font-family:ui-monospace,monospace}
#detail .meta{color:var(--dim);font-size:12px;margin-bottom:14px}
#detail .pattern{background:#0b1016;border:1px solid var(--line);border-radius:4px;padding:10px;
  font:12px/1.7 ui-monospace,monospace;word-break:break-word;color:#9fd2f5}
#detail p{font-size:13px;color:#aab6c4}
#detail .label{font-size:11px;text-transform:uppercase;letter-spacing:.7px;color:var(--dim);margin:16px 0 6px}
button.copy{background:var(--panel);border:1px solid var(--line);border-radius:3px;color:var(--text);
  font:12px ui-monospace,monospace;padding:4px 9px;cursor:pointer;margin-top:8px}
button.copy:hover{border-color:var(--accent)}
.pane{display:none;overflow:auto;padding:18px 20px;height:calc(100vh - 100px)}
.pane.on{display:block}
.pane.wide{grid-column:1 / -1}
table{border-collapse:collapse;width:100%;font-size:13px;margin:12px 0}
th,td{border-bottom:1px solid var(--line);padding:6px 8px;text-align:left;vertical-align:top}
th{color:var(--dim);font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.5px}
article{max-width:900px;margin:0 auto}
article h1{font-size:22px;margin:0 0 16px;letter-spacing:0}
article h2{font-size:17px;margin:26px 0 10px;border-bottom:1px solid var(--line);padding-bottom:6px}
article h3{font-size:15px;margin:20px 0 8px}
article p,article li{color:#b6c2d1}
pre.code{background:#0b1016;border:1px solid var(--line);border-radius:4px;padding:12px;
  overflow:auto;font-size:12.5px;line-height:1.6}
pre.code code{color:#9fd2f5}
:not(pre)>code{background:#18202a;border-radius:3px;padding:1px 5px;font-size:12.5px;color:#9fd2f5}
blockquote{border-left:2px solid var(--line);margin:12px 0;padding:2px 12px;color:var(--dim)}
.doclist{display:grid;grid-template-columns:repeat(auto-fill,minmax(280px,1fr));gap:10px}
.doclist a{display:block;background:var(--panel);border:1px solid var(--line);border-radius:6px;
  padding:12px 14px;color:var(--text)}
.doclist a:hover{border-color:var(--accent);text-decoration:none}
.doclist .sub{color:var(--dim);font-size:12px;margin-top:6px;font-family:ui-monospace,monospace}
.empty{padding:40px 16px;color:var(--dim)}
footer{position:fixed;bottom:0;right:0;padding:4px 10px;font-size:11px;color:#3f4b58;background:var(--bg)}
"""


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


APP = r"""
<header>
  <h1>cs2-reverse <span>signatures</span></h1>
  <div class="stats" id="stats"></div>
  <input type="search" id="q" placeholder="search name, binary, rva" autocomplete="off" spellcheck="false">
</header>
<nav>
  <button id="tab-sigs" aria-selected="true">Signatures</button>
  <button id="tab-docs" aria-selected="false">Documentation</button>
  <button id="tab-sims" aria-selected="false">Simulators</button>
</nav>
<div class="filters" id="filters"></div>
<main>
  <div id="list"><div id="spacer"></div></div>
  <aside id="detail"><div class="empty">Select a function.</div></aside>
</main>
<div class="pane wide" id="pane-docs"><div class="empty">Loading…</div></div>
<div class="pane wide" id="pane-sims"><div class="empty">Loading…</div></div>
<footer id="foot"></footer>
"""

SCRIPT = r"""
(function(){
  "use strict";
  var ROW = 28, list = document.getElementById("list"), spacer = document.getElementById("spacer"),
      detail = document.getElementById("detail"), q = document.getElementById("q"),
      statsEl = document.getElementById("stats"), filtersEl = document.getElementById("filters"),
      paneDocs = document.getElementById("pane-docs"), paneSims = document.getElementById("pane-sims"),
      foot = document.getElementById("foot");

  var rows = [], keys = [], binaryOf = [], visible = [], selected = -1, activeBinary = null,
      manifest = null, cache = {}, tab = "sigs";

  function fmt(n){ return n.toLocaleString("ru-RU"); }

  function fetchJson(url){
    if (cache[url]) return Promise.resolve(cache[url]);
    if (window.__DATA__ && window.__DATA__[url]){
      cache[url] = window.__DATA__[url];
      return Promise.resolve(cache[url]);
    }
    return fetch(url).then(function(r){ return r.json(); }).then(function(j){ cache[url] = j; return j; });
  }
  function esc(text){
    return String(text).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  }

  function render(){
    var height = list.clientHeight, scroll = list.scrollTop;
    var first = Math.max(0, Math.floor(scroll / ROW) - 4);
    var count = Math.ceil(height / ROW) + 8;
    var last = Math.min(visible.length, first + count);
    var parts = [];
    for (var i = first; i < last; i++){
      var r = visible[i];
      parts.push('<div class="row' + (i === selected ? '' : '') + '"' +
        (i === selected ? ' aria-selected="true"' : '') +
        ' style="top:' + (i * ROW) + 'px" data-i="' + i + '">' +
        '<span class="name">' + esc(r.name) + '</span>' +
        '<span class="bin">' + r.binary + '</span>' +
        '<span class="rva">' + r.rva + '</span></div>');
    }
    spacer.style.height = (visible.length * ROW) + "px";
    spacer.innerHTML = parts.join("");
    if (!parts.length){
      spacer.innerHTML = '<div class="empty">Nothing matches.</div>';
    }
  }

  function applyFilter(){
    var needle = q.value.trim().toLowerCase();
    visible = [];
    for (var i = 0; i < rows.length; i++){
      if (activeBinary !== null && rows[i].b !== activeBinary) continue;
      if (needle && keys[i].indexOf(needle) === -1) continue;
      visible.push(rows[i]);
    }
    selected = -1;
    list.scrollTop = 0;
    render();
    statsEl.innerHTML = "<b>" + fmt(visible.length) + "</b> of <b>" + fmt(rows.length) + "</b> signatures";
  }

  function showDetail(row){
    detail.innerHTML = '<div class="empty">Loading…</div>';
    fetchJson("data/bins/" + row.slug + ".json").then(function(chunk){
      var info = chunk[row.rva] || {};
      var html = [];
      html.push("<h2>" + esc(row.name) + "</h2>");
      html.push('<div class="meta">' + row.binary + " &middot; RVA " + row.rva +
                (info.c ? " &middot; " + info.c : "") + "</div>");
      if (info.p){
        html.push('<div class="label">pattern (' + info.p.split(" ").length + " bytes)</div>");
        html.push('<div class="pattern" id="pat">' + info.p + "</div>");
        html.push('<button class="copy" id="copy">copy pattern</button>');
      } else {
        html.push('<div class="label">pattern</div><div class="pattern">not stored</div>');
      }
      if (info.d) html.push('<div class="label">description</div><p>' + info.d + "</p>");
      if (info.f) html.push('<div class="label">reconstructed file</div><p class="mono">' + info.f + "</p>");
      detail.innerHTML = html.join("");
      var copy = document.getElementById("copy");
      if (copy) copy.onclick = function(){
        var text = document.getElementById("pat").textContent;
        if (navigator.clipboard) navigator.clipboard.writeText(text);
        copy.textContent = "copied";
        setTimeout(function(){ copy.textContent = "copy pattern"; }, 1200);
      };
    });
  }

  list.addEventListener("scroll", function(){ if (tab === "sigs") render(); }, { passive: true });
  spacer.addEventListener("click", function(event){
    var row = event.target.closest(".row");
    if (!row) return;
    selected = parseInt(row.getAttribute("data-i"), 10);
    render();
    showDetail(visible[selected]);
  });
  q.addEventListener("input", applyFilter);
  window.addEventListener("keydown", function(event){
    if (event.key === "/" && document.activeElement !== q){ event.preventDefault(); q.focus(); }
  });

  function selectTab(name){
    tab = name;
    document.getElementById("tab-sigs").setAttribute("aria-selected", name === "sigs");
    document.getElementById("tab-docs").setAttribute("aria-selected", name === "docs");
    document.getElementById("tab-sims").setAttribute("aria-selected", name === "sims");
    list.style.display = name === "sigs" ? "" : "none";
    detail.style.display = name === "sigs" ? "" : "none";
    filtersEl.style.display = name === "sigs" ? "" : "none";
    paneDocs.classList.toggle("on", name === "docs");
    paneSims.classList.toggle("on", name === "sims");
    if (name === "docs" && paneDocs.dataset.loaded !== "1") loadDocs();
    if (name === "sims" && paneSims.dataset.loaded !== "1") loadSims();
  }
  document.getElementById("tab-sigs").onclick = function(){ selectTab("sigs"); };
  document.getElementById("tab-docs").onclick = function(){ selectTab("docs"); };
  document.getElementById("tab-sims").onclick = function(){ selectTab("sims"); };

  function loadDocs(){
    paneDocs.dataset.loaded = "1";
    fetchJson("data/docs.json").then(function(docs){
      if (!docs.length){ paneDocs.innerHTML = '<div class="empty">No documents.</div>'; return; }
      paneDocs.innerHTML = '<div class="doclist">' + docs.map(function(d){
        return '<a href="' + d.href + '"><strong>' + d.title.replace(/[<>&]/g, "") +
               '</strong><div class="sub">' + d.file + "</div></a>";
      }).join("") + "</div>";
    });
  }
  function loadSims(){
    paneSims.dataset.loaded = "1";
    fetchJson("data/sims.json").then(function(sims){
      if (!sims.length){ paneSims.innerHTML = '<div class="empty">No simulators.</div>'; return; }
      paneSims.innerHTML = "<table><thead><tr><th>simulator</th><th>build script</th><th>lines</th></tr></thead><tbody>" +
        sims.map(function(s){
          return "<tr><td class=mono>" + s.file + "</td><td class=mono>" + (s.build || "—") +
                 "</td><td>" + s.lines + "</td></tr>";
        }).join("") + "</tbody></table>";
    });
  }

  fetchJson("data/manifest.json").then(function(m){
    manifest = m;
    foot.textContent = "build " + m.build + " · generated " + m.generated;
    return fetchJson("data/index.json");
  }).then(function(index){
    var slugs = {};
    manifest.binaries.forEach(function(b, i){ slugs[b.name] = b.slug; });
    for (var i = 0; i < index.length; i++){
      var r = index[i];
      rows.push({ name: r[0], binary: r[1], rva: r[2], slug: slugs[r[1]] || "unknown" });
      keys.push((r[0] + " " + r[1] + " " + r[2]).toLowerCase());
    }
    var chips = ['<button data-bin="" aria-pressed="true">all <b>' + fmt(rows.length) + "</b></button>"];
    manifest.binaries.forEach(function(b){
      chips.push('<button data-bin="' + b.name + '" aria-pressed="false">' + b.name +
                 " <b>" + fmt(b.count) + "</b></button>");
    });
    filtersEl.innerHTML = chips.join("");
    filtersEl.addEventListener("click", function(event){
      var button = event.target.closest("button");
      if (!button) return;
      var value = button.getAttribute("data-bin");
      activeBinary = value ? value : null;
      Array.prototype.forEach.call(filtersEl.children, function(child){
        child.setAttribute("aria-pressed", child === button ? "true" : "false");
      });
      applyFilter();
    });
    applyFilter();
  });
})();
"""


def build(args):
    started = time.time()
    rows = synthetic_rows(args.synthetic) if args.synthetic else read_signatures(args.db)
    out = args.out
    os.makedirs(os.path.join(out, "data", "bins"), exist_ok=True)
    os.makedirs(os.path.join(out, "docs"), exist_ok=True)

    binaries = {}
    for row in rows:
        binaries.setdefault(row["binary"], [])

    index = []
    chunks = {name: {} for name in binaries}
    for row in rows:
        index.append([row["name"], row["binary"], row["rva"]])
        chunks[row["binary"]][row["rva"]] = {
            "p": row["pattern"], "c": row["category"], "f": row["file"], "d": row["description"],
        }

    manifest = {
        "generated": time.strftime("%Y-%m-%d %H:%M"),
        "build": args.build or "unknown",
        "total": len(rows),
        "binaries": [
            {"name": name, "slug": slugify(name), "count": len(chunks[name])}
            for name in sorted(binaries, key=lambda b: (-len(chunks[b]), b))
        ],
    }

    def dump(path, payload):
        with open(os.path.join(out, path), "w", encoding="utf-8") as handle:
            json.dump(payload, handle, ensure_ascii=False, separators=(",", ":"))

    dump("data/manifest.json", manifest)
    dump("data/index.json", index)
    for entry in manifest["binaries"]:
        dump("data/bins/%s.json" % entry["slug"], chunks[entry["name"]])

    docs = []
    docs_dir = args.docs_dir
    if os.path.isdir(docs_dir):
        for name in sorted(os.listdir(docs_dir)):
            if not name.endswith(".md"):
                continue
            path = os.path.join(docs_dir, name)
            source = open(path, encoding="utf-8", errors="replace").read()
            title = doc_title(source, name)
            slug = slugify(name[:-3])
            body = ('<article><a href="../index.html">&larr; back</a>%s</article>'
                    % markdown_to_html(source))
            with open(os.path.join(out, "docs", slug + ".html"), "w", encoding="utf-8") as handle:
                handle.write(page(title, body))
            docs.append({"title": title, "file": name, "href": "docs/%s.html" % slug})
    dump("data/docs.json", docs)

    sims = []
    sims_dir = os.path.join("docs", "simulators")
    if os.path.isdir(sims_dir):
        for name in sorted(os.listdir(sims_dir)):
            if not name.endswith(".cpp"):
                continue
            stem = name[:-4]
            build_script = None
            for candidate in os.listdir(sims_dir):
                if candidate.endswith(".bat") and stem.split("_")[-1] in candidate:
                    build_script = candidate
                    break
            lines = sum(1 for _ in open(os.path.join(sims_dir, name), encoding="utf-8", errors="replace"))
            sims.append({"file": name, "build": build_script or "", "lines": lines})
    dump("data/sims.json", sims)

    payload = {}
    if args.inline:
        cache = {"data/manifest.json": manifest, "data/index.json": index,
                 "data/docs.json": docs, "data/sims.json": sims}
        for entry in manifest["binaries"]:
            cache["data/bins/%s.json" % entry["slug"]] = chunks[entry["name"]]
        payload = cache
    script = "<script>window.__DATA__=%s;%s</script>" % (
        json.dumps(payload, ensure_ascii=False, separators=(",", ":")) if args.inline else "{}",
        SCRIPT)
    with open(os.path.join(out, "index.html"), "w", encoding="utf-8") as handle:
        handle.write(page("cs2-reverse signatures", APP, script))

    elapsed = time.time() - started
    total_bytes = sum(os.path.getsize(os.path.join(root, f))
                      for root, _, files in os.walk(out) for f in files)
    print("rows        : %d" % len(rows))
    print("binaries    : %d" % len(manifest["binaries"]))
    print("docs        : %d" % len(docs))
    print("simulators  : %d" % len(sims))
    print("output      : %s (%.1f MB, %.2f s)" % (out, total_bytes / 1048576, elapsed))
    print("first paint : index.html %d B + index.json %d B" % (
        os.path.getsize(os.path.join(out, "index.html")),
        os.path.getsize(os.path.join(out, "data", "index.json"))))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--db", default="data/function_signatures.json")
    parser.add_argument("--docs-dir", default="docs")
    parser.add_argument("--out", default="site/dist")
    parser.add_argument("--build", default="", help="game build id shown in the footer")
    parser.add_argument("--repo", default="", help="reserved for blob links")
    parser.add_argument("--synthetic", type=int, default=0, help="generate N fake rows (perf test)")
    parser.add_argument("--inline", action="store_true",
                        help="embed all JSON into index.html: one file, works offline")
    args = parser.parse_args()
    if not args.synthetic and not os.path.exists(args.db):
        print("database not found: %s" % args.db, file=sys.stderr)
        return 1
    build(args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
