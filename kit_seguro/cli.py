"""Command line interface: kit-seguro scan ..."""

from __future__ import annotations

import argparse
import sys
from typing import List, Optional

from . import __version__
from .kev import load_kev
from .osv import ScannerError, load_osv_json, parse_osv_output, run_osv_scanner
from .priority import HOJE, ORDER, SEMANA, counts, prioritize
from .report import LEVELS, render_html, render_json

EXIT_OK = 0
EXIT_ERROR = 2
EXIT_THRESHOLD = 3


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="kit-seguro",
        description="Analisa dependências e imagens e gera um relatório de "
        "segurança em português, por prioridade.",
    )
    p.add_argument("--version", action="version", version=f"kit-seguro {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="analisar uma pasta, uma imagem ou um JSON do OSV-Scanner")
    target = s.add_mutually_exclusive_group(required=True)
    target.add_argument("path", nargs="?", help="pasta do projeto a analisar")
    target.add_argument("--image", help="imagem de contentor (ex.: nginx:1.25)")
    target.add_argument("--from-json", help="usar um resultado JSON já gerado pelo OSV-Scanner")

    s.add_argument("-o", "--output", default="relatorio-seguranca.html",
                   help="ficheiro HTML do relatório (padrão: relatorio-seguranca.html)")
    s.add_argument("--json-output", help="guardar também os resultados em JSON")
    s.add_argument("--org", help="nome da organização, para o cabeçalho do relatório")
    s.add_argument("--kev-file", help="ficheiro local do catálogo CISA KEV (uso offline)")
    s.add_argument("--no-kev", action="store_true", help="não consultar o catálogo KEV")
    s.add_argument("--offline", action="store_true",
                   help="usar bases de dados locais do OSV-Scanner (sem rede)")
    s.add_argument("--osv-scanner", help="caminho para o executável osv-scanner")
    s.add_argument("--fail-on", choices=["hoje", "semana", "nunca"], default="nunca",
                   help="código de saída 3 se houver itens neste nível ou acima (para CI)")
    return p


def _print_summary(findings, packages: int) -> None:
    c = counts(findings)
    print(f"Kit Seguro: {packages} componente(s) verificados")
    for level in ORDER:
        info = LEVELS[level]
        print(f"  {info['icon']} {info['title']}: {c[level]}")


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)

    try:
        if args.from_json:
            data, target = load_osv_json(args.from_json)
        elif args.image:
            target = args.image
            data = run_osv_scanner(target, image=True, offline=args.offline,
                                   scanner=args.osv_scanner)
        else:
            target = args.path
            data = run_osv_scanner(target, offline=args.offline, scanner=args.osv_scanner)
    except (ScannerError, OSError, ValueError) as exc:
        print(f"[kit-seguro] Erro: {exc}", file=sys.stderr)
        return EXIT_ERROR

    result = parse_osv_output(data)
    kev = None if args.no_kev else load_kev(args.kev_file)
    findings = prioritize(result.findings, kev)

    html_out = render_html(
        result, findings, target=target, organization=args.org,
        kev_available=kev is not None, offline=args.offline,
        imported=bool(args.from_json),
    )
    with open(args.output, "w", encoding="utf-8") as fh:
        fh.write(html_out)
    if args.json_output:
        with open(args.json_output, "w", encoding="utf-8") as fh:
            fh.write(render_json(findings, result, kev is not None))

    _print_summary(findings, result.packages_scanned)
    print(f"Relatório: {args.output}")

    c = counts(findings)
    if args.fail_on == "hoje" and c[HOJE]:
        return EXIT_THRESHOLD
    if args.fail_on == "semana" and (c[HOJE] or c[SEMANA]):
        return EXIT_THRESHOLD
    return EXIT_OK
