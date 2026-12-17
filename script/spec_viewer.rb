#!/usr/bin/env ruby
# frozen_string_literal: true

require "cgi"
require "fileutils"
require "json"

ROOT = File.expand_path("..", __dir__)
OUT_PATH = File.join(ROOT, "tmp", "spec.html")

def steps(_factory = nil, &_block)
  nil
end

require_relative "../test/varar/spec_rules"
Dir.glob(File.join(ROOT, "test/varar/**/*.steps.rb")).sort.each { |f| require f }

DOC_ORDER = %w[
  README.md
  SECURITY.md
  PERF.md
  GLOSSARY.md
  spec/0_operation.md
  spec/1_client.md
  spec/2_dispatcher.md
  spec/3_provisioner.md
  spec/4_harness.md
  spec/5_sandbox.md
  spec/6_capabilities.md
  spec/7_session-lifecycle.md
].select { |rel| File.exist?(File.join(ROOT, rel)) }

def parse_glossary(root)
  path = File.join(root, "GLOSSARY.md")
  return [] unless File.exist?(path)

  entries = []
  blocks = File.read(path).split(/\n{2,}/)
  i = 0
  while i < blocks.length
    if blocks[i].strip =~ /\A\*\*([^*]+)\*\*\z/
      term = Regexp.last_match(1).strip
      defn = (blocks[i + 1] || "").strip
      slug = term.downcase.gsub(/[^a-z0-9]+/, "-").gsub(/\A-|-\z/, "")
      variants = [term.downcase]
      base = term.downcase
      if base.end_with?("y") && !%w[ay ey oy uy].any? { |s| base.end_with?(s) }
        variants << "#{base[0..-2]}ies"
      elsif base.end_with?("x", "s", "ch", "sh")
        variants << "#{base}es"
      else
        variants << "#{base}s"
      end
      entries << { term: term, slug: slug, definition: defn, variants: variants.uniq }
      i += 2
    else
      i += 1
    end
  end
  entries
end

glossary = parse_glossary(ROOT)

file_contents = {}
rules_by_doc = Hash.new { |h, k| h[k] = [] }
rules_by_id = {}
SpecRules.all_rules.each_value do |rule|
  parsed_files = rule.files.map do |entry|
    path, range = entry.split("#", 2)
    start_line = nil
    end_line = nil
    if range && range =~ /\AL(\d+)(?:-L(\d+))?\z/
      start_line = Regexp.last_match(1).to_i
      end_line = (Regexp.last_match(2) || start_line).to_i
    end
    full = File.join(ROOT, path)
    file_contents[path] ||= File.exist?(full) ? File.read(full) : nil
    { entry: entry, path: path, start_line: start_line, end_line: end_line }
  end
  entry = {
    id: rule.id,
    spec: rule.spec,
    canonical_doc: rule.spec.split("#", 2).first,
    sentences: rule.sentences,
    status: rule.status.to_s,
    tags: rule.tags.map(&:to_s),
    files: parsed_files,
    note: rule.note
  }
  rules_by_id[rule.id] = entry
  rules_by_doc[entry[:canonical_doc]] << entry
end

SpecRules.all_aliases.each do |al|
  base = rules_by_id.fetch(al.rule_id)
  rel = al.spec.split("#", 2).first
  rules_by_doc[rel] << base.merge(spec: al.spec, sentences: al.sentences, aliased: true)
end

docs = DOC_ORDER.map do |rel|
  content = File.read(File.join(ROOT, rel))
  title = content[/^#\s+(.+)$/, 1] || rel
  doc_rules = rules_by_doc[rel]
  {
    path: rel,
    title: title,
    markdown: content,
    rules: doc_rules,
    counts: {
      implemented: doc_rules.count { |r| r[:status] == "implemented" },
      failing: doc_rules.count { |r| r[:status] == "failing" },
      todo: doc_rules.count { |r| r[:status] == "todo" },
      someday: doc_rules.count { |r| r[:status] == "someday" },
      every_harness: doc_rules.count { |r| r[:tags].include?("every_harness") }
    }
  }
end

all_rules = SpecRules.all_rules.values
summary = {
  total: all_rules.size,
  implemented: all_rules.count { |r| r.status == :implemented },
  failing: all_rules.count { |r| r.status == :failing },
  todo: all_rules.count { |r| r.status == :todo },
  someday: all_rules.count { |r| r.status == :someday },
  every_harness: all_rules.count { |r| r.tags.include?(:every_harness) }
}

payload_json = JSON.generate({ root: ROOT, summary: summary, docs: docs, file_contents: file_contents, glossary: glossary })
  .gsub("</", "<\\/")
  .gsub("\u2028", "\\u2028")
  .gsub("\u2029", "\\u2029")

html = <<~'HTML'.sub("__PAYLOAD_JSON__") { payload_json }
  <!doctype html>
  <html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>agent-plane Spec Overlay</title>
    <style>
      :root {
        --bg: #0f1117;
        --panel: #161a23;
        --border: #262c3a;
        --text: #e6ebf5;
        --muted: #8b95a7;
        --impl-bg: rgba(34, 197, 94, 0.16);
        --impl-bd: #22c55e;
        --failing-bg: rgba(239, 68, 68, 0.18);
        --failing-bd: #ef4444;
        --todo-bg: rgba(245, 158, 11, 0.16);
        --todo-bd: #f59e0b;
        --someday-bg: rgba(148, 163, 184, 0.14);
        --someday-bd: #64748b;
        --accent: #60a5fa;
      }
      * { box-sizing: border-box; }
      body {
        margin: 0;
        background: var(--bg);
        color: var(--text);
        font: 15px/1.6 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
        display: grid;
        grid-template-columns: 240px minmax(0, 1fr) 440px;
        min-height: 100vh;
      }
      aside.left {
        background: var(--panel);
        border-right: 1px solid var(--border);
        padding: 18px 14px;
        position: sticky;
        top: 0;
        height: 100vh;
        overflow-y: auto;
      }
      aside.right {
        background: var(--panel);
        border-left: 1px solid var(--border);
        padding: 18px 16px;
        position: sticky;
        top: 0;
        height: 100vh;
        overflow-y: auto;
      }
      .file-viewer {
        margin-top: 10px;
        background: #0b0d12;
        border: 1px solid var(--border);
        border-radius: 6px;
        overflow: hidden;
      }
      .file-viewer-head {
        display: flex;
        justify-content: space-between;
        align-items: center;
        padding: 6px 10px;
        background: var(--panel);
        border-bottom: 1px solid var(--border);
        font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
        font-size: 11px;
        color: var(--muted);
      }
      .file-viewer-head a { color: var(--accent); text-decoration: none; }
      .file-code {
        max-height: 52vh;
        overflow: auto;
        font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
        font-size: 11.5px;
        line-height: 1.45;
        padding: 6px 0;
      }
      .code-line {
        display: grid;
        grid-template-columns: 42px 1fr;
        padding: 0 10px 0 4px;
        white-space: pre;
      }
      .code-line.hl { background: rgba(96, 165, 250, 0.18); }
      .ln { color: var(--muted); text-align: right; padding-right: 10px; user-select: none; }
      .file-link.active { outline: 1px solid var(--accent); background: rgba(96, 165, 250, 0.2); }
      aside h1 { font-size: 16px; margin: 0 0 12px; letter-spacing: 0.02em; }
      .stat-grid {
        display: grid;
        grid-template-columns: repeat(3, 1fr);
        gap: 6px;
        margin-bottom: 14px;
      }
      .stat {
        background: var(--bg);
        border: 1px solid var(--border);
        border-radius: 6px;
        padding: 6px 8px;
        text-align: center;
      }
      .stat strong { display: block; font-size: 16px; }
      .stat span { font-size: 11px; color: var(--muted); }
      .stat.impl strong { color: var(--impl-bd); }
      .stat.failing strong { color: var(--failing-bd); }
      .stat.todo strong { color: var(--todo-bd); }
      .stat.someday strong { color: var(--someday-bd); }
      .filters {
        display: flex;
        flex-wrap: wrap;
        gap: 6px;
        margin-bottom: 16px;
      }
      .pill {
        background: var(--bg);
        color: var(--muted);
        border: 1px solid var(--border);
        border-radius: 999px;
        padding: 3px 10px;
        font-size: 12px;
        cursor: pointer;
      }
      .pill.active {
        color: var(--text);
        border-color: var(--accent);
        background: rgba(96, 165, 250, 0.16);
      }
      nav a {
        display: flex;
        justify-content: space-between;
        align-items: center;
        color: var(--text);
        text-decoration: none;
        padding: 7px 10px;
        border-radius: 6px;
        margin-bottom: 3px;
        font-size: 13px;
      }
      nav a:hover, nav a.active { background: rgba(255, 255, 255, 0.06); }
      nav .mini { font-size: 11px; color: var(--muted); font-variant-numeric: tabular-nums; }
      main {
        padding: 28px 40px 80px;
        max-width: 860px;
      }
      .doc-header {
        display: flex;
        justify-content: space-between;
        align-items: baseline;
        border-bottom: 1px solid var(--border);
        padding-bottom: 10px;
        margin-bottom: 20px;
      }
      .doc-path { color: var(--muted); font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }
      h1, h2, h3 { line-height: 1.3; margin-top: 1.5em; }
      code {
        background: rgba(255, 255, 255, 0.07);
        padding: 1px 5px;
        border-radius: 4px;
        font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
        font-size: 0.9em;
      }
      pre {
        background: var(--panel);
        border: 1px solid var(--border);
        border-radius: 8px;
        padding: 12px 14px;
        overflow-x: auto;
        line-height: 1.45;
      }
      pre code { background: none; padding: 0; }
      table {
        border-collapse: collapse;
        width: 100%;
        margin: 14px 0;
        font-size: 13.5px;
      }
      th, td {
        border: 1px solid var(--border);
        padding: 7px 10px;
        text-align: left;
      }
      th { background: var(--panel); }
      .oath {
        border-radius: 4px;
        padding: 1px 3px;
        border-bottom: 2px solid transparent;
        cursor: pointer;
        transition: opacity 0.15s, outline 0.15s;
      }
      .oath.implemented { background: var(--impl-bg); border-bottom-color: var(--impl-bd); }
      .oath.failing { background: var(--failing-bg); border-bottom-color: var(--failing-bd); }
      .oath.todo { background: var(--todo-bg); border-bottom-color: var(--todo-bd); }
      .oath.someday { background: var(--someday-bg); border-bottom-color: var(--someday-bd); color: var(--muted); }
      .oath.selected { outline: 2px solid var(--accent); outline-offset: 1px; }
      .oath-list-item {
        background: var(--panel);
        border: 1px solid var(--border);
        border-radius: 8px;
        padding: 12px 14px;
        margin-bottom: 10px;
        cursor: pointer;
        transition: border-color 0.15s;
      }
      .oath-list-item:hover { border-color: #3b4459; }
      .oath-list-item.selected { border-color: var(--accent); }
      .oath-list-meta {
        display: flex;
        flex-wrap: wrap;
        gap: 8px;
        align-items: center;
        margin-bottom: 8px;
        font-size: 12px;
      }
      .oath-list-doc {
        color: var(--accent);
        text-decoration: none;
        font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
        font-size: 11.5px;
        margin-left: auto;
      }
      .oath-list-doc:hover { text-decoration: underline; }
      .oath-list-sentences p { margin: 4px 0; font-size: 14px; }
      .badge {
        font-size: 11px;
        padding: 2px 7px;
        border-radius: 999px;
        font-weight: 600;
        text-transform: uppercase;
      }
      .badge.implemented { background: var(--impl-bg); color: var(--impl-bd); }
      .badge.failing { background: var(--failing-bg); color: var(--failing-bd); }
      .badge.todo { background: var(--todo-bg); color: var(--todo-bd); }
      .badge.someday { background: var(--someday-bg); color: #cbd5e1; }
      .badge.tag { background: rgba(96, 165, 250, 0.15); color: var(--accent); text-transform: none; }
      .inspector-title {
        font-size: 12px;
        text-transform: uppercase;
        letter-spacing: 0.06em;
        color: var(--muted);
        margin: 0 0 12px;
      }
      .inspector-box {
        background: var(--bg);
        border: 1px solid var(--border);
        border-radius: 8px;
        padding: 14px;
        font-size: 13px;
      }
      .inspector-box .row { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; margin-bottom: 10px; }
      .inspector-box h4 {
        margin: 14px 0 6px;
        font-size: 11px;
        text-transform: uppercase;
        letter-spacing: 0.05em;
        color: var(--muted);
      }
      .file-link {
        display: block;
        color: var(--accent);
        text-decoration: none;
        font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
        font-size: 12px;
        padding: 5px 8px;
        border-radius: 5px;
        background: rgba(96, 165, 250, 0.08);
        margin-bottom: 5px;
        word-break: break-all;
      }
      .file-link:hover { background: rgba(96, 165, 250, 0.18); }
      .quote {
        border-left: 2px solid var(--border);
        padding-left: 10px;
        color: var(--text);
        margin: 6px 0;
        font-size: 12.5px;
      }
      .muted { color: var(--muted); }
      .glossary-term {
        border-bottom: 1px dotted #94a3b8;
        cursor: help;
      }
      .glossary-term:hover {
        border-bottom-color: var(--accent);
        color: #fff;
      }
      #glossary-popover {
        position: fixed;
        z-index: 1000;
        max-width: 340px;
        background: #0f172a;
        border: 1px solid #475569;
        border-radius: 8px;
        padding: 10px 12px;
        box-shadow: 0 10px 28px rgba(0, 0, 0, 0.55);
        font-size: 12.5px;
        line-height: 1.45;
        color: var(--text);
        pointer-events: none;
        display: none;
      }
      #glossary-popover .gp-title {
        font-weight: 700;
        color: var(--accent);
        margin-bottom: 4px;
      }
      #glossary-popover .gp-hint {
        margin-top: 6px;
        font-size: 11px;
        color: var(--muted);
      }
      .glossary-highlight {
        background: rgba(96, 165, 250, 0.2);
        border-radius: 4px;
        padding: 2px 4px;
        transition: background 0.6s;
      }
      pre { position: relative; }
      .code-lang {
        position: absolute;
        top: 6px;
        right: 10px;
        font-size: 10px;
        text-transform: uppercase;
        letter-spacing: 0.06em;
        color: var(--muted);
        user-select: none;
      }
      .tok-com { color: #64748b; font-style: italic; }
      .tok-key { color: #7dd3fc; }
      .tok-str { color: #fcd34d; }
      .tok-num { color: #c4b5fd; }
      .tok-cmd { color: #86efac; }
      .tok-flg { color: #93c5fd; }
    </style>
  </head>
  <body>
    <aside class="left">
      <h1>agent-plane spec</h1>
      <div class="filters" id="filters"></div>
      <nav id="nav"></nav>
    </aside>
    <main>
      <div id="content"></div>
    </main>
    <aside class="right">
      <div class="inspector-title">Oath Inspector</div>
      <div id="inspector"></div>
    </aside>
    <div id="glossary-popover"></div>
    <script>
      const DATA = __PAYLOAD_JSON__;
      const ALL_CANONICAL_RULES = DATA.docs.flatMap(d => d.rules.filter(r => !r.aliased));
      let activeDoc = DATA.docs[0].path;
      let activeFilter = null;
      let selectedRuleId = null;
      let selectedFileIdx = 0;

      function esc(s) {
        return s.replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
      }

      function matchesFilter(r) {
        if (!activeFilter) return true;
        if (["implemented", "failing", "todo", "someday"].includes(activeFilter)) return r.status === activeFilter;
        return r.tags.includes(activeFilter);
      }

      function renderInline(text, rules) {
        let html = esc(text);
        for (const r of rules) {
          for (const s of r.sentences) {
            const target = esc(s);
            if (!html.includes(target)) continue;
            const sel = r.id === selectedRuleId ? " selected" : "";
            const cls = `oath ${r.status}${sel}`;
            html = html.replace(target, `<span class="${cls}" data-rule="${esc(r.id)}">${target}</span>`);
          }
        }
        html = html.replace(/`([^`]+)`/g, "<code>$1</code>");
        html = html.replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
        html = html.replace(/\[([^\]]+)\]\(([^)]+)\)/g, '<a href="$2" style="color:var(--accent)">$1</a>');
        return html;
      }

      function highlightCode(raw, lang) {
        const l = (lang || "").toLowerCase();
        const lines = raw.split("\n");
        if (l === "yaml" || l === "yml") {
          return lines.map(line => {
            if (/^\s*#/.test(line)) return `<span class="tok-com">${esc(line)}</span>`;
            const idx = line.indexOf(":");
            if (idx > 0 && /^(\s*-?\s*)([A-Za-z0-9_.-]+)$/.test(line.slice(0, idx))) {
              const m = line.slice(0, idx).match(/^(\s*-?\s*)([A-Za-z0-9_.-]+)$/);
              let rest = esc(line.slice(idx + 1));
              rest = rest.replace(/(&quot;[^&]*&quot;|'[^']*')/g, '<span class="tok-str">$1</span>');
              rest = rest.replace(/\b(true|false|null|\d+(?:GiB|MiB)?)\b/g, '<span class="tok-num">$1</span>');
              rest = rest.replace(/(#.*)$/, '<span class="tok-com">$1</span>');
              return `${esc(m[1])}<span class="tok-key">${esc(m[2])}</span>:${rest}`;
            }
            return esc(line)
              .replace(/(&quot;[^&]*&quot;|'[^']*')/g, '<span class="tok-str">$1</span>')
              .replace(/(#.*)$/, '<span class="tok-com">$1</span>');
          }).join("\n");
        }
        if (l === "sh" || l === "shell" || l === "bash" || l === "zsh") {
          return lines.map(line => {
            if (/^\s*#/.test(line)) return `<span class="tok-com">${esc(line)}</span>`;
            const m = line.match(/^(\s*)(\$\s+)?([A-Za-z0-9_./-]+)(.*)$/);
            if (!m) return esc(line);
            const [, ws, prompt, cmd, restRaw] = m;
            let rest = esc(restRaw)
              .replace(/(&quot;[^&]*&quot;|'[^']*')/g, '<span class="tok-str">$1</span>')
              .replace(/(\s--?[A-Za-z0-9_-]+)/g, '<span class="tok-flg">$1</span>');
            return `${esc(ws)}${prompt ? `<span class="tok-com">${esc(prompt)}</span>` : ""}<span class="tok-cmd">${esc(cmd)}</span>${rest}`;
          }).join("\n");
        }
        if (l === "json") {
          return esc(raw)
            .replace(/(&quot;[^&]*&quot;)(\s*:)/g, '<span class="tok-key">$1</span>$2')
            .replace(/(:\s*)(&quot;[^&]*&quot;)/g, '$1<span class="tok-str">$2</span>')
            .replace(/\b(true|false|null|-?\d+(?:\.\d+)?)\b/g, '<span class="tok-num">$1</span>');
        }
        return esc(raw);
      }

      function renderMarkdown(md, rules) {
        const lines = md.split("\n");
        let out = [];
        let inCode = false;
        let codeLang = "";
        let codeIndent = 0;
        let codeBuf = [];
        let inList = false;
        let inTable = false;
        for (let i = 0; i < lines.length; i++) {
          const line = lines[i];
          const fence = line.match(/^(\s*)```(\S*)\s*$/);
          if (fence) {
            if (inList) { out.push("</ul>"); inList = false; }
            if (inTable) { out.push("</tbody></table>"); inTable = false; }
            if (inCode) {
              const langTag = codeLang ? `<span class="code-lang">${esc(codeLang)}</span>` : "";
              out.push(`<pre>${langTag}<code>${highlightCode(codeBuf.join("\n"), codeLang)}</code></pre>`);
              codeBuf = [];
              codeLang = "";
              codeIndent = 0;
              inCode = false;
            } else {
              inCode = true;
              codeIndent = fence[1].length;
              codeLang = fence[2] || "";
            }
            continue;
          }
          if (inCode) {
            const stripped = codeIndent > 0 && line.startsWith(" ".repeat(codeIndent)) ? line.slice(codeIndent) : line;
            codeBuf.push(stripped);
            continue;
          }
          if (line.trim().startsWith("|") && line.trim().endsWith("|")) {
            if (inList) { out.push("</ul>"); inList = false; }
            const cells = line.trim().slice(1, -1).split("|").map(c => c.trim());
            if (!inTable) {
              out.push("<table><thead><tr>" + cells.map(c => `<th>${renderInline(c, rules)}</th>`).join("") + "</tr></thead><tbody>");
              inTable = true;
              if (lines[i + 1] && lines[i + 1].includes("---")) i++;
            } else {
              out.push("<tr>" + cells.map(c => `<td>${renderInline(c, rules)}</td>`).join("") + "</tr>");
            }
            continue;
          }
          if (inTable) { out.push("</tbody></table>"); inTable = false; }
          if (/^#{1,3}\s+/.test(line)) {
            if (inList) { out.push("</ul>"); inList = false; }
            const level = line.match(/^#+/)[0].length;
            out.push(`<h${level}>${renderInline(line.replace(/^#+\s+/, ""), rules)}</h${level}>`);
          } else if (/^[-*]\s+/.test(line) || /^\d+\.\s+/.test(line)) {
            if (!inList) { out.push("<ul>"); inList = true; }
            out.push(`<li>${renderInline(line.replace(/^([-*]|\d+\.)\s+/, ""), rules)}</li>`);
          } else if (line.trim() === "") {
            if (inList) { out.push("</ul>"); inList = false; }
          } else {
            if (inList) { out.push("</ul>"); inList = false; }
            out.push(`<p>${renderInline(line, rules)}</p>`);
          }
        }
        if (inList) out.push("</ul>");
        if (inTable) out.push("</tbody></table>");
        return out.join("\n");
      }

      const FILTER_LABELS = {
        implemented: "Implemented",
        failing: "Failing",
        todo: "Todo",
        someday: "Someday",
        every_harness: "@every-harness"
      };

      function renderFilters() {
        const opts = [
          ["implemented", `Implemented (${DATA.summary.implemented})`],
          ["failing", `Failing (${DATA.summary.failing})`],
          ["todo", `Todo (${DATA.summary.todo})`],
          ["someday", `Someday (${DATA.summary.someday})`],
          ["every_harness", `@every-harness (${DATA.summary.every_harness})`]
        ];
        document.getElementById("filters").innerHTML = opts.map(([k, label]) =>
          `<button class="pill ${activeFilter === k ? "active" : ""}" data-filter="${k}">${label}</button>`
        ).join("");
        document.querySelectorAll(".pill").forEach(btn => {
          btn.onclick = () => {
            const next = btn.dataset.filter;
            activeFilter = activeFilter === next ? null : next;
            selectedRuleId = null;
            selectedFileIdx = 0;
            renderAll();
          };
        });
      }

      function renderNav() {
        document.getElementById("nav").innerHTML = DATA.docs.map(d => {
          const total = d.rules.length;
          const done = d.counts.implemented;
          const failBadge = d.counts.failing > 0 ? ` <span style="color:var(--failing-bd)">(${d.counts.failing}!)</span>` : "";
          const active = !activeFilter && d.path === activeDoc ? "active" : "";
          return `<a href="#" class="${active}" data-doc="${esc(d.path)}">
            <span>${esc(d.title)}</span>
            <span class="mini">${done}/${total}${failBadge}</span>
          </a>`;
        }).join("");
        document.querySelectorAll("#nav a").forEach(a => {
          a.onclick = e => {
            e.preventDefault();
            activeFilter = null;
            activeDoc = a.dataset.doc;
            selectedRuleId = null;
            selectedFileIdx = 0;
            renderAll();
          };
        });
      }

      function renderFileViewer(fileRef) {
        if (!fileRef) return "";
        const raw = DATA.file_contents[fileRef.path];
        if (raw == null) return `<div class="muted">File content unavailable.</div>`;
        const lines = raw.split("\n");
        const s = fileRef.start_line;
        const e = fileRef.end_line || s;
        const rows = lines.map((line, i) => {
          const n = i + 1;
          const hl = s && n >= s && n <= e ? " hl" : "";
          return `<div class="code-line${hl}" id="code-ln-${n}"><span class="ln">${n}</span><span>${esc(line)}</span></div>`;
        }).join("");
        const label = s ? `${fileRef.path} (L${s}${e !== s ? "-L" + e : ""})` : fileRef.path;
        return `
          <div class="file-viewer">
            <div class="file-viewer-head">
              <span>${esc(label)}</span>
              <a href="file://${esc(DATA.root)}/${esc(fileRef.path)}" target="_blank">open</a>
            </div>
            <div class="file-code" id="file-code-scroll">${rows}</div>
          </div>
        `;
      }

      function renderInspector(rulesPool) {
        const rule = rulesPool.find(r => r.id === selectedRuleId) || rulesPool[0];
        if (!rule) {
          document.getElementById("inspector").innerHTML = `<p class="muted">Click any oath to inspect its status and implementation files.</p>`;
          return;
        }
        selectedRuleId = rule.id;
        if (selectedFileIdx >= rule.files.length) selectedFileIdx = 0;
        const tags = rule.tags.map(t => `<span class="badge tag">@${esc(t)}</span>`).join(" ");
        const filesHtml = rule.files.length > 0
          ? rule.files.map((f, idx) => {
              const cls = idx === selectedFileIdx ? "file-link active" : "file-link";
              const label = f.start_line ? `${f.path} : L${f.start_line}${f.end_line !== f.start_line ? "-L" + f.end_line : ""}` : f.path;
              return `<a class="${cls}" href="#" data-file-idx="${idx}">${esc(label)}</a>`;
            }).join("")
          : `<div class="muted">Not implemented yet.</div>`;
        const activeFile = rule.files[selectedFileIdx] || null;
        const canonicalLink = (rule.aliased || activeFilter)
          ? `<div style="margin-bottom:8px"><a class="file-link" href="#" id="jump-canonical">Open in ${esc(rule.canonical_doc)} →</a></div>`
          : "";

        document.getElementById("inspector").innerHTML = `
          <div class="inspector-box">
            <div class="row">
              <code>${esc(rule.id)}</code>
              <span class="badge ${rule.status}">${rule.status}</span>
              ${tags}
            </div>
            ${canonicalLink}
            ${rule.note ? `<div class="muted">${esc(rule.note)}</div>` : ""}
            <h4>Implemented in</h4>
            ${filesHtml}
            ${renderFileViewer(activeFile)}
          </div>
        `;
        const jump = document.getElementById("jump-canonical");
        if (jump) {
          jump.onclick = e => {
            e.preventDefault();
            activeFilter = null;
            activeDoc = rule.canonical_doc;
            selectedRuleId = rule.id;
            selectedFileIdx = 0;
            renderAll();
          };
        }
        document.querySelectorAll("[data-file-idx]").forEach(a => {
          a.onclick = e => {
            e.preventDefault();
            selectedFileIdx = Number(a.dataset.fileIdx);
            renderInspector(rulesPool);
          };
        });
        if (activeFile && activeFile.start_line) {
          const target = document.getElementById(`code-ln-${activeFile.start_line}`);
          if (target) target.scrollIntoView({ block: "center" });
        }
      }

      const GLOSSARY_BY_SLUG = Object.fromEntries((DATA.glossary || []).map(g => [g.slug, g]));
      const GLOSSARY_VARIANT_TO_SLUG = {};
      const allVariants = [];
      for (const g of (DATA.glossary || [])) {
        for (const v of g.variants) {
          GLOSSARY_VARIANT_TO_SLUG[v] = g.slug;
          allVariants.push(v);
        }
      }
      allVariants.sort((a, b) => b.length - a.length);
      const GLOSSARY_RE = allVariants.length
        ? new RegExp("\\b(" + allVariants.map(v => v.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|") + ")\\b", "gi")
        : null;

      function jumpToGlossaryTerm(slug) {
        activeFilter = null;
        activeDoc = "GLOSSARY.md";
        selectedRuleId = null;
        selectedFileIdx = 0;
        renderAll();
        const entry = GLOSSARY_BY_SLUG[slug];
        if (!entry) return;
        const strongs = document.querySelectorAll("#content strong");
        for (const el of strongs) {
          if (el.textContent.trim().toLowerCase() === entry.term.toLowerCase()) {
            el.classList.add("glossary-highlight");
            el.scrollIntoView({ behavior: "smooth", block: "center" });
            break;
          }
        }
      }

      const popover = document.getElementById("glossary-popover");
      function wireGlossaryPopovers(root) {
        root.querySelectorAll(".glossary-term").forEach(el => {
          el.addEventListener("mouseenter", e => {
            const g = GLOSSARY_BY_SLUG[el.dataset.term];
            if (!g) return;
            popover.innerHTML = `<div class="gp-title">${esc(g.term)}</div><div>${esc(g.definition)}</div><div class="gp-hint">Click to open in GLOSSARY.md</div>`;
            popover.style.display = "block";
            const rect = el.getBoundingClientRect();
            const top = rect.bottom + 8 + popover.offsetHeight > window.innerHeight
              ? Math.max(8, rect.top - popover.offsetHeight - 8)
              : rect.bottom + 8;
            const left = Math.min(window.innerWidth - popover.offsetWidth - 12, Math.max(8, rect.left));
            popover.style.top = top + "px";
            popover.style.left = left + "px";
          });
          el.addEventListener("mouseleave", () => {
            popover.style.display = "none";
          });
          el.addEventListener("click", e => {
            e.preventDefault();
            e.stopPropagation();
            popover.style.display = "none";
            jumpToGlossaryTerm(el.dataset.term);
          });
        });
      }

      function annotateGlossary(root) {
        if (!GLOSSARY_RE || activeDoc === "GLOSSARY.md") return new Set();
        const found = new Set();
        const skipTags = new Set(["CODE", "PRE", "A", "H1", "H2", "H3", "H4", "SCRIPT", "STYLE"]);
        const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT, {
          acceptNode(node) {
            if (!node.nodeValue || !node.nodeValue.trim()) return NodeFilter.FILTER_REJECT;
            let p = node.parentNode;
            while (p && p !== root) {
              if (skipTags.has(p.nodeName) || (p.classList && p.classList.contains("glossary-term"))) {
                return NodeFilter.FILTER_REJECT;
              }
              p = p.parentNode;
            }
            return NodeFilter.FILTER_ACCEPT;
          }
        });
        const nodes = [];
        while (walker.nextNode()) nodes.push(walker.currentNode);
        for (const node of nodes) {
          const text = node.nodeValue;
          GLOSSARY_RE.lastIndex = 0;
          if (!GLOSSARY_RE.test(text)) continue;
          GLOSSARY_RE.lastIndex = 0;
          const frag = document.createDocumentFragment();
          let last = 0;
          let m;
          while ((m = GLOSSARY_RE.exec(text)) !== null) {
            if (m.index > last) frag.appendChild(document.createTextNode(text.slice(last, m.index)));
            const slug = GLOSSARY_VARIANT_TO_SLUG[m[0].toLowerCase()];
            if (slug) {
              found.add(slug);
              const span = document.createElement("span");
              span.className = "glossary-term";
              span.dataset.term = slug;
              span.textContent = m[0];
              frag.appendChild(span);
            } else {
              frag.appendChild(document.createTextNode(m[0]));
            }
            last = m.index + m[0].length;
          }
          if (last < text.length) frag.appendChild(document.createTextNode(text.slice(last)));
          node.parentNode.replaceChild(frag, node);
        }
        wireGlossaryPopovers(root);
      }

      function renderFilterList() {
        const list = ALL_CANONICAL_RULES.filter(matchesFilter);
        renderInspector(list);
        const items = list.map(r => {
          const sel = r.id === selectedRuleId ? " selected" : "";
          const tags = r.tags.map(t => `<span class="badge tag">@${esc(t)}</span>`).join(" ");
          const sentencesHtml = r.sentences.map(s => {
            let txt = esc(s)
              .replace(/`([^`]+)`/g, "<code>$1</code>")
              .replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
            return `<p><span class="oath ${r.status}">${txt}</span></p>`;
          }).join("");
          return `<div class="oath-list-item${sel}" data-rule="${esc(r.id)}">
            <div class="oath-list-meta">
              <code>${esc(r.id)}</code>
              <span class="badge ${r.status}">${r.status}</span>
              ${tags}
              <a class="oath-list-doc" href="#" data-jump-doc="${esc(r.canonical_doc)}" data-jump-rule="${esc(r.id)}">${esc(r.canonical_doc)}</a>
            </div>
            <div class="oath-list-sentences">${sentencesHtml}</div>
          </div>`;
        }).join("");

        document.getElementById("content").innerHTML = `
          <div class="doc-header">
            <span class="doc-path">${esc(FILTER_LABELS[activeFilter] || activeFilter)}</span>
            <span class="doc-path">${list.length} oaths across all specs</span>
          </div>
          ${items || '<p class="muted">No oaths match this filter.</p>'}
        `;
        document.querySelectorAll(".oath-list-item").forEach(el => {
          el.onclick = () => {
            selectedRuleId = el.dataset.rule;
            selectedFileIdx = 0;
            renderFilterList();
          };
        });
        document.querySelectorAll("[data-jump-doc]").forEach(a => {
          a.onclick = e => {
            e.preventDefault();
            e.stopPropagation();
            activeFilter = null;
            activeDoc = a.dataset.jumpDoc;
            selectedRuleId = a.dataset.jumpRule;
            selectedFileIdx = 0;
            renderAll();
          };
        });
        annotateGlossary(document.getElementById("content"));
      }

      function renderDoc() {
        if (activeFilter) {
          renderFilterList();
          return;
        }
        const doc = DATA.docs.find(d => d.path === activeDoc) || DATA.docs[0];
        renderInspector(doc.rules);
        document.getElementById("content").innerHTML = `
          <div class="doc-header">
            <span class="doc-path">${esc(doc.path)}</span>
            <span class="doc-path">${doc.counts.implemented} done · ${doc.counts.failing} failing · ${doc.counts.todo} todo · ${doc.counts.someday} someday</span>
          </div>
          ${renderMarkdown(doc.markdown, doc.rules)}
        `;
        document.querySelectorAll(".oath").forEach(el => {
          el.onclick = () => {
            selectedRuleId = el.dataset.rule;
            selectedFileIdx = 0;
            renderDoc();
          };
        });
        annotateGlossary(document.getElementById("content"));
      }

      function renderAll() {
        renderFilters();
        renderNav();
        renderDoc();
      }
      renderAll();
    </script>
  </body>
  </html>
HTML

FileUtils.mkdir_p(File.dirname(OUT_PATH))
File.write(OUT_PATH, html)
puts "Wrote #{OUT_PATH} (#{summary[:implemented]} implemented, #{summary[:failing]} failing, #{summary[:todo]} todo, #{summary[:someday]} someday)"
