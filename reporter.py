"""Report generation: JSON and a self-contained HTML report (Jinja2)."""
import json
import re
from pathlib import Path

from jinja2 import Environment

HTML_TEMPLATE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>OSINT Report: {{ report.target }}</title>
<style>
  :root { --bg:#fff; --fg:#1a1a1a; --muted:#6b7280; --card:#f6f7f9; --line:#dcdfe4;
          --accent:#2457c5; --bad:#b3261e; }
  @media (prefers-color-scheme: dark) {
    :root { --bg:#14161a; --fg:#e8e8e8; --muted:#9aa0a6; --card:#1d2026; --line:#2e333b;
            --accent:#7aa2ff; --bad:#ff8a80; }
  }
  body { font-family: system-ui, "Segoe UI", Roboto, sans-serif; background:var(--bg);
         color:var(--fg); margin:0; padding:2rem 1rem; line-height:1.5; }
  main { max-width: 960px; margin: 0 auto; }
  h1 { margin:0 0 .25rem; font-size:1.6rem; }
  .meta { color:var(--muted); font-size:.9rem; margin-bottom:1.5rem; }
  section { background:var(--card); border:1px solid var(--line); border-radius:10px;
            padding:1rem 1.25rem; margin-bottom:1.25rem; overflow-x:auto; }
  h2 { margin:0 0 .75rem; font-size:1.15rem; color:var(--accent); text-transform:capitalize; }
  dl { margin:0; display:grid; grid-template-columns: minmax(140px, 220px) 1fr; gap:.4rem 1rem; }
  dt { font-weight:600; word-break:break-word; }
  dt.err, dd.err { color:var(--bad); }
  dd { margin:0; word-break:break-word; }
  ul { margin:0; padding-left:1.1rem; }
  .muted { color:var(--muted); }
  details summary { cursor:pointer; color:var(--accent); }
  footer { color:var(--muted); font-size:.8rem; margin-top:2rem; }
</style>
</head>
<body>
<main>
  <h1>OSINT Report: {{ report.target }}</h1>
  <div class="meta">Type: {{ report.type }} &middot; Generated: {{ report.generated_at }}
    &middot; Modules: {{ report.results.keys() | join(", ") }}</div>

  {% macro render(v) %}
    {%- if v is mapping -%}
      <dl>{% for k, x in v.items() %}
        <dt class="{{ 'err' if k == 'error' else '' }}">{{ k }}</dt>
        <dd class="{{ 'err' if k == 'error' else '' }}">{{ render(x) }}</dd>
      {% endfor %}</dl>
    {%- elif v is sequence and v is not string -%}
      {%- if v | length == 0 -%}<span class="muted">none</span>
      {%- elif v | length > 15 -%}
        <details><summary>{{ v | length }} items</summary>
        <ul>{% for x in v %}<li>{{ render(x) }}</li>{% endfor %}</ul></details>
      {%- else -%}
        <ul>{% for x in v %}<li>{{ render(x) }}</li>{% endfor %}</ul>
      {%- endif -%}
    {%- elif v is none or v == "" -%}<span class="muted">&mdash;</span>
    {%- elif v is string and v.startswith(("http://", "https://")) -%}
      <a href="{{ v }}" rel="noopener noreferrer" target="_blank">{{ v }}</a>
    {%- else -%}{{ v }}
    {%- endif -%}
  {% endmacro %}

  {% for name, data in report.results.items() %}
  <section>
    <h2>{{ name }}</h2>
    {{ render(data) }}
  </section>
  {% endfor %}

  <footer>Generated from publicly available data. Verify findings manually before relying on them.</footer>
</main>
</body>
</html>
"""


def _slug(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", text).strip("_")[:80] or "target"


def save_json(report: dict, out_dir: str) -> Path:
    path = Path(out_dir) / f"{_slug(report['target'])}_{report['timestamp']}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
    return path


def save_html(report: dict, out_dir: str) -> Path:
    path = Path(out_dir) / f"{_slug(report['target'])}_{report['timestamp']}.html"
    path.parent.mkdir(parents=True, exist_ok=True)
    env = Environment(autoescape=True)
    html = env.from_string(HTML_TEMPLATE).render(report=report)
    path.write_text(html, encoding="utf-8")
    return path


def save_reports(report: dict, out_dir: str, formats) -> list:
    """formats: iterable containing 'json' and/or 'html'."""
    saved = []
    if "json" in formats:
        saved.append(save_json(report, out_dir))
    if "html" in formats:
        saved.append(save_html(report, out_dir))
    return saved
