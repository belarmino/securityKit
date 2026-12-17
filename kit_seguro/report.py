"""Self-contained HTML report in Portuguese.

Every value that comes from scan data is escaped: advisory text is
third-party content and must never be able to inject markup.
"""

from __future__ import annotations

import html
import json
import urllib.parse
from dataclasses import asdict
from datetime import datetime
from typing import List, Optional

from . import __version__
from .osv import Finding, ScanResult
from .priority import HOJE, MONITORIZAR, ORDER, SEMANA, counts
from .severity import label_pt

LEVELS = {
    HOJE: {
        "title": "Agir hoje",
        "icon": "🔴",
        "css": "hoje",
        "advice": (
            "Vulnerabilidades já exploradas por atacantes ou de gravidade crítica. "
            "Atualize para a versão corrigida hoje. Se não for possível, isole o "
            "sistema ou desative a funcionalidade afetada e registe a exceção."
        ),
    },
    SEMANA: {
        "title": "Esta semana",
        "icon": "🟠",
        "css": "semana",
        "advice": (
            "Gravidade alta, ou gravidade ainda desconhecida. Planeie a "
            "atualização para os próximos dias e confirme se o componente "
            "está exposto à internet."
        ),
    },
    MONITORIZAR: {
        "title": "Monitorizar",
        "icon": "⚪",
        "css": "monitorizar",
        "advice": (
            "Gravidade média ou baixa. Inclua na próxima manutenção "
            "programada e volte a verificar no próximo relatório."
        ),
    },
}

_CSS = """
:root{--fg:#1d2430;--muted:#5b6575;--line:#e3e7ee;--bg:#f6f7f9;
--hoje:#c62828;--hoje-bg:#fdecec;--semana:#c96a00;--semana-bg:#fff3e3;
--mon:#55606e;--mon-bg:#eef1f5;--ok:#1b7f45}
*{box-sizing:border-box}
body{margin:0;font:15px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
color:var(--fg);background:var(--bg)}
main{max-width:1080px;margin:0 auto;padding:32px 20px 48px}
header h1{margin:0 0 4px;font-size:26px}
.meta{color:var(--muted);font-size:14px}
.cards{display:grid;grid-template-columns:repeat(3,1fr);gap:14px;margin:24px 0}
.card{background:#fff;border:1px solid var(--line);border-radius:10px;padding:16px;
border-top:5px solid}
.card .n{font-size:34px;font-weight:700;line-height:1.1}
.card.hoje{border-top-color:var(--hoje)}.card.hoje .n{color:var(--hoje)}
.card.semana{border-top-color:var(--semana)}.card.semana .n{color:var(--semana)}
.card.monitorizar{border-top-color:var(--mon)}.card.monitorizar .n{color:var(--mon)}
.panel{background:#fff;border:1px solid var(--line);border-radius:10px;padding:18px 20px;
margin:18px 0}
.panel h2{margin:0 0 8px;font-size:19px}
.advice{color:var(--muted);margin:0 0 12px}
table{width:100%;border-collapse:collapse;font-size:14px}
th,td{text-align:left;padding:8px 6px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-size:12px;text-transform:uppercase;letter-spacing:.04em;color:var(--muted)}
code{font:13px ui-monospace,Menlo,Consolas,monospace}
.tag{display:inline-block;padding:1px 7px;border-radius:999px;font-size:12px;font-weight:600}
.tag.kev{background:var(--hoje);color:#fff}
.sev{font-weight:600}
a{color:#1f5fbf}
.empty{color:var(--ok);font-weight:600}
.small{font-size:13px;color:var(--muted)}
ul.todo{margin:6px 0 0;padding-left:20px}
footer{margin-top:28px;font-size:12px;color:var(--muted)}
@media(max-width:720px){.cards{grid-template-columns:1fr}
table,thead,tbody,tr,td,th{display:block}thead{display:none}
td{border:none;padding:2px 0}tr{border-bottom:1px solid var(--line);padding:8px 0}}
@media print{body{background:#fff}.panel,.card{break-inside:avoid}}
"""


def _e(value: object) -> str:
    return html.escape(str(value), quote=True)


def _osv_link(vuln_id: str) -> str:
    url = "https://osv.dev/vulnerability/" + urllib.parse.quote(vuln_id, safe="")
    return f'<a href="{_e(url)}" rel="noopener noreferrer">{_e(vuln_id)}</a>'


def _score_cell(f: Finding) -> str:
    label = label_pt(f.score)
    num = f" ({f.score:.1f})" if f.score is not None else ""
    return f'<span class="sev">{_e(label)}</span>{_e(num)}'


def _row(f: Finding) -> str:
    ids = ", ".join(_osv_link(i) for i in f.ids)
    cves = ", ".join(_e(c) for c in f.cves if c not in f.ids)
    exploited = '<span class="tag kev">Explorada</span>' if f.exploited else "—"
    fixed = ", ".join(_e(v) for v in f.fixed_versions) or "Sem versão corrigida conhecida"
    summary = _e(f.summary) if f.summary else '<span class="small">Sem resumo</span>'
    return (
        "<tr>"
        f"<td><code>{_e(f.package)}</code><br><span class='small'>{_e(f.ecosystem)}"
        f" · {_e(f.version)}</span></td>"
        f"<td>{summary}<br><span class='small'>{ids}{(' · ' + cves) if cves else ''}</span></td>"
        f"<td>{_score_cell(f)}</td>"
        f"<td>{exploited}</td>"
        f"<td>{fixed}</td>"
        f"<td class='small'>{_e(f.source)}</td>"
        "</tr>"
    )


def _section(level: str, findings: List[Finding]) -> str:
    info = LEVELS[level]
    items = [f for f in findings if f.priority == level]
    head = f"<h2>{info['icon']} {_e(info['title'])} ({len(items)})</h2>"
    advice = f"<p class='advice'>{_e(info['advice'])}</p>"
    if not items:
        return f"<section class='panel'>{head}<p class='empty'>Nada neste nível.</p></section>"
    rows = "".join(_row(f) for f in items)
    table = (
        "<table><thead><tr><th>Componente</th><th>Vulnerabilidade</th>"
        "<th>Gravidade</th><th>Exploração</th><th>Versão corrigida</th>"
        "<th>Origem</th></tr></thead><tbody>" + rows + "</tbody></table>"
    )
    return f"<section class='panel'>{head}{advice}{table}</section>"


def _todo(findings: List[Finding]) -> str:
    c = counts(findings)
    steps = []
    if c[HOJE]:
        pkgs = sorted({f.package for f in findings if f.priority == HOJE})
        shown = ", ".join(_e(p) for p in pkgs[:5]) + ("…" if len(pkgs) > 5 else "")
        steps.append(f"Atualizar hoje: {shown}.")
    if c[SEMANA]:
        steps.append(
            f"Planear esta semana a correção de {c[SEMANA]} vulnerabilidade(s) de gravidade alta ou desconhecida."
        )
    if c[MONITORIZAR]:
        steps.append(f"Incluir {c[MONITORIZAR]} item(ns) na próxima manutenção.")
    if not steps:
        steps.append("Nenhuma vulnerabilidade conhecida encontrada. Repetir a análise regularmente.")
    steps.append("Voltar a correr esta análise depois das atualizações para confirmar.")
    return "<ul class='todo'>" + "".join(f"<li>{s}</li>" for s in steps) + "</ul>"


def render_html(
    result: ScanResult,
    findings: List[Finding],
    *,
    target: str,
    organization: Optional[str],
    kev_available: bool,
    offline: bool,
    imported: bool = False,
    generated_at: Optional[datetime] = None,
) -> str:
    when = (generated_at or datetime.now()).strftime("%d/%m/%Y %H:%M")
    c = counts(findings)
    org = f"{_e(organization)} · " if organization else ""
    kev_note = (
        "Catálogo de vulnerabilidades exploradas (CISA KEV): consultado."
        if kev_available
        else "Catálogo de vulnerabilidades exploradas (CISA KEV): indisponível nesta análise; "
        "a prioridade usa só a gravidade."
    )
    privacy = (
        "Resultado importado de um ficheiro JSON do OSV-Scanner; esta execução não usou a rede para a análise."
        if imported
        else "Modo offline: nenhuma informação saiu desta máquina."
        if offline
        else "Para comparar com a base OSV.dev são enviados apenas nomes e versões de "
        "componentes; o código-fonte nunca sai desta máquina."
    )
    cards = "".join(
        f"<div class='card {LEVELS[l]['css']}'><div class='n'>{c[l]}</div>"
        f"<div>{LEVELS[l]['icon']} {_e(LEVELS[l]['title'])}</div></div>"
        for l in ORDER
    )
    sections = "".join(_section(l, findings) for l in ORDER)

    return f"""<!DOCTYPE html>
<html lang="pt">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Relatório de segurança · Kit Seguro</title>
<style>{_CSS}</style>
</head>
<body>
<main>
<header>
<h1>Relatório de segurança</h1>
<div class="meta">{org}Gerado em {_e(when)} · Analisado: <code>{_e(target)}</code> ·
{result.packages_scanned} componente(s) verificados</div>
</header>
<div class="cards">{cards}</div>
<section class="panel">
<h2>O que fazer agora</h2>
{_todo(findings)}
</section>
{sections}
<section class="panel">
<h2>Como ler este relatório</h2>
<p class="small">{_e(kev_note)} A gravidade vem das bases públicas OSV.dev e NVD (CVSS).
<strong>Agir hoje</strong> = vulnerabilidade já explorada por atacantes ou crítica (CVSS ≥ 9);
<strong>Esta semana</strong> = alta (CVSS 7–8,9) ou desconhecida;
<strong>Monitorizar</strong> = média ou baixa.</p>
<p class="small">{_e(privacy)}</p>
<p class="small">Limitações: esta análise cobre as dependências declaradas e imagens de contentores.
Não analisa configurações de servidores, equipamentos de rede nem código próprio, e não substitui
uma auditoria de segurança.</p>
</section>
<footer>Kit Seguro {_e(__version__)} · software livre · baseado em OSV-Scanner e OSV.dev</footer>
</main>
</body>
</html>
"""


def render_json(findings: List[Finding], result: ScanResult, kev_available: bool) -> str:
    payload = {
        "tool": "kit-seguro",
        "version": __version__,
        "packages_scanned": result.packages_scanned,
        "kev_available": kev_available,
        "counts": counts(findings),
        "findings": [asdict(f) | {"cves": f.cves} for f in findings],
    }
    return json.dumps(payload, ensure_ascii=False, indent=2)
