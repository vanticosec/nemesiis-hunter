#!/usr/bin/env python3
"""
nemesiis_hunter.py

Varre logs W3C do IIS em busca de sinais de exploracao do NemesIIS
(CVE-2026-142748), a falha de execucao remota de codigo sem autenticacao
no ASP.NET sobre .NET Framework hospedado no IIS.

O script e defensivo: ele so le logs. Nao envia requisicoes e nao contem
payload de exploracao.

Sinais procurados (baseados nos relatos publicos da Huntress, Unit 42 e
Searchlight Cyber):

  * caminhos que apontam para C:\\Windows\\WinSxS, em especial pastas do
    aspnet_webadmin (ferramenta legada de administracao do ASP.NET)
  * token de sessao cookieless no caminho, como /(X(A))/
  * varios segmentos com tres ou mais pontos, como /.../
  * URI com mais de 259 caracteres (forca o fallback da checagem de caminho)
  * aspas tipograficas (U+201C, U+201D) e separadores de linha (U+2028,
    U+2029), crus ou codificados em porcentagem
  * a sequencia ,1) logo apos uma aspa
  * requisicoes sem User-Agent
  * leitura de arquivos de saida no formato o_XXXXXX.txt
  * rajadas do mesmo IP testando pastas WinSxS diferentes em poucos segundos
  * caminho que comeca com /:",1) (todas as requisicoes analisadas pela Huntress)
  * palavras de VB.NET no caminho, como Shared Sub New
  * marcadores das campanhas (NEMESIIS-END, NEMESIIS-RCE, NEMESISEND9F3A,
    ENDNMSS...) em qualquer campo do log, inclusive User-Agent
  * caminhos de sondagem e nomes de webshell vistos nos ataques
  * IPs de origem listados em iocs/nemesiis_iocs.csv

Importante: o codigo de status HTTP nao prova nada. Houve exploracao com
sucesso registrada como 500, e 404 em caminho forjado nao significa que o
servidor esta corrigido.

Uso:
    python3 nemesiis_hunter.py C:\\inetpub\\logs\\LogFiles
    python3 nemesiis_hunter.py u_ex261209.log --json resultado.json
    python3 nemesiis_hunter.py logs/ --csv achados.csv --min-score 40

Requer apenas a biblioteca padrao do Python 3.8 ou superior.
Licenca: MIT. Vantico, https://vantico.com.br
"""

from __future__ import annotations

import argparse
import csv
import gzip
import json
import os
import re
import sys
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Dict, Iterable, Iterator, List, Optional
from urllib.parse import unquote

__version__ = "1.1.0"

# Caracteres Unicode usados para escapar do contexto de string no compilador
SUSPICIOUS_CHARS = {
    "\u201c": "U+201C aspa esquerda",
    "\u201d": "U+201D aspa direita",
    "\u2028": "U+2028 separador de linha",
    "\u2029": "U+2029 separador de paragrafo",
}
SUSPICIOUS_ENCODED = {
    "%e2%80%9c": "U+201C codificado",
    "%e2%80%9d": "U+201D codificado",
    "%e2%80%a8": "U+2028 codificado",
    "%e2%80%a9": "U+2029 codificado",
    "%u201c": "U+201C codificado (%u)",
    "%u201d": "U+201D codificado (%u)",
    "%u2028": "U+2028 codificado (%u)",
    "%u2029": "U+2029 codificado (%u)",
}

RE_COOKIELESS = re.compile(r"/\([A-Za-z]\([^/)]*\)\)/")
RE_MULTIDOT = re.compile(r"(?<=/)\.{3,}(?=/)")
RE_WINSXS = re.compile(r"winsxs", re.I)
RE_WEBADMIN = re.compile(r"aspnet_webadmin", re.I)
RE_WINSXS_FOLDER = re.compile(r"winsxs[/\\]+([^/\\]+)", re.I)
RE_OUTPUT_FILE = re.compile(r"(?:^|[/\\])o_[A-Za-z0-9]{6}\.txt$", re.I)
RE_QUOTE_MARKER = re.compile(r"[\u201c\u201d\"'],1\)")
RE_PATH_START = re.compile(r"^/:[\u201c\u201d\"?],1\)")
RE_VB_CODE = re.compile(
    r"(Shared[+\s]+Sub[+\s]+New|HttpContext\.Current|#Const[+\s]|#End[+\s]?If|"
    r"Sub[+\s]R\(__ctrl\)|Process\.Start|WScript\.Shell|CreateObject\()", re.I)
RE_MARKER = re.compile(
    r"(NEMESIIS|NEMESISEND|ENDNMSS|__NEM_|X-NemesIIS|X-VulTriggered|hackedhacked)", re.I)
RE_PROBE = re.compile(
    r"(nemesiis-probe\.aspx|NonexistantProbe\.aspx\.js|/Probe\.ashx|iisstart\.htm\.js)$", re.I)
RE_WEBSHELL = re.compile(
    r"(?:^|/)(_vti_[0-9a-f]{6}|w[0-9a-f]{8}|nms_[a-z0-9]{3,}|resp[0-9a-f]{4,}|ant)\.aspx$", re.I)
RE_OUTPUT_ANY = re.compile(
    r"(?:^|/)(o|o_[a-z0-9]{6}|nmx_[0-9a-f]{8}|nem_[0-9a-f]{8}|n[0-9a-f]{8}|"
    r"r[0-9a-f]{6}|zz_probe|nm)\.(txt|t|out)$", re.I)

SEVERITY_LEVELS = [(70, "critica"), (40, "alta"), (20, "media"), (1, "baixa")]


@dataclass
class Finding:
    file: str
    line: int
    timestamp: str
    client_ip: str
    method: str
    uri: str
    status: str
    user_agent: str
    score: int = 0
    severity: str = "nenhuma"
    reasons: List[str] = field(default_factory=list)


def severity_for(score: int) -> str:
    for threshold, name in SEVERITY_LEVELS:
        if score >= threshold:
            return name
    return "nenhuma"


def open_log(path: str):
    if path.endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return open(path, "r", encoding="utf-8", errors="replace")


def iter_log_files(paths: Iterable[str]) -> Iterator[str]:
    for p in paths:
        if os.path.isdir(p):
            for root, _dirs, files in os.walk(p):
                for name in sorted(files):
                    if name.lower().endswith((".log", ".log.gz", ".txt")):
                        yield os.path.join(root, name)
        elif os.path.isfile(p):
            yield p
        else:
            print(f"[aviso] caminho nao encontrado: {p}", file=sys.stderr)


def parse_w3c(path: str) -> Iterator[tuple]:
    """Le um log W3C do IIS respeitando a linha #Fields de cada bloco."""
    fields: List[str] = []
    with open_log(path) as fh:
        for lineno, raw in enumerate(fh, 1):
            line = raw.rstrip("\r\n")
            if not line:
                continue
            if line.startswith("#"):
                if line.lower().startswith("#fields:"):
                    fields = line.split(":", 1)[1].split()
                continue
            if not fields:
                continue
            parts = line.split(" ")
            if len(parts) != len(fields):
                # Linha fora do padrao. Guarda o que der para analisar.
                parts = parts[: len(fields)] + [""] * (len(fields) - len(parts))
            yield lineno, dict(zip(fields, parts))


def analyze_uri(stem: str, query: str) -> tuple[int, List[str]]:
    score = 0
    reasons: List[str] = []

    full = stem if query in ("", "-") else f"{stem}?{query}"
    lowered = full.lower()
    decoded = unquote(full)

    winsxs = bool(RE_WINSXS.search(decoded))
    if winsxs and RE_WEBADMIN.search(decoded):
        score += 40
        reasons.append("alvo WinSxS aspnet_webadmin")
    elif winsxs:
        score += 25
        reasons.append("caminho aponta para WinSxS")

    if winsxs and decoded.split("?")[0].lower().rstrip("/").endswith("default.aspx"):
        score += 10
        reasons.append("default.aspx dormente do WinSxS")

    if RE_COOKIELESS.search(decoded):
        score += 15
        reasons.append("token de sessao cookieless no caminho")

    dots = len(RE_MULTIDOT.findall(decoded))
    if dots >= 3:
        score += 20
        reasons.append(f"{dots} segmentos com tres ou mais pontos")
    elif dots >= 1:
        score += 5
        reasons.append(f"{dots} segmento com tres ou mais pontos")

    if len(stem) > 259:
        score += 10
        reasons.append(f"URI longa ({len(stem)} caracteres)")

    found_chars = [label for ch, label in SUSPICIOUS_CHARS.items() if ch in decoded]
    found_enc = [label for enc, label in SUSPICIOUS_ENCODED.items() if enc in lowered]
    if found_chars or found_enc:
        score += 20
        detail = ", ".join(found_chars) if found_chars else ", ".join(found_enc)
        if found_enc:
            detail += " (veio codificado na URL)"
        reasons.append("delimitadores Unicode: " + detail)

    if RE_QUOTE_MARKER.search(decoded):
        score += 10
        reasons.append("sequencia de aspa seguida de ,1)")

    # O IIS pode gravar caracteres fora do ASCII como "?". Um "?" literal no
    # cs-uri-stem junto com WinSxS e travessia e um bom indicio.
    if winsxs and "?" in stem and dots >= 1:
        score += 10
        reasons.append("interrogacao literal no caminho (Unicode perdido no log)")

    path_only = decoded.split("?")[0]
    if RE_OUTPUT_FILE.search(path_only):
        score += 30
        reasons.append("leitura de arquivo de saida o_XXXXXX.txt")
    elif RE_OUTPUT_ANY.search(path_only):
        score += 25
        reasons.append("leitura de arquivo de saida usado pelas campanhas (o, nmx_, nem_, nm.t...)")

    if RE_PATH_START.search(decoded):
        score += 30
        reasons.append('caminho comeca com /:",1) (assinatura do exploit)')

    if RE_VB_CODE.search(decoded):
        score += 30
        reasons.append("codigo VB.NET no caminho (Shared Sub New, HttpContext...)")

    if RE_MARKER.search(decoded):
        score += 40
        reasons.append("marcador das campanhas NemesIIS na URL")

    if RE_PROBE.search(path_only):
        score += 20
        reasons.append("caminho de sondagem usado pelos scanners do NemesIIS")

    if RE_WEBSHELL.search(path_only):
        score += 35
        reasons.append("nome de arquivo igual ao de webshells vistos nos ataques")

    return score, reasons


def load_ioc_ips(path: Optional[str]) -> Dict[str, str]:
    """Le os IPs do CSV de IOCs. Linhas com # sao comentario."""
    ips: Dict[str, str] = {}
    if not path or not os.path.isfile(path):
        return ips
    with open(path, encoding="utf-8") as fh:
        rows = (line for line in fh if line.strip() and not line.startswith("#"))
        for row in csv.DictReader(rows):
            if row.get("type") in ("ip", "scan_ip"):
                ips[row["value"].strip()] = row.get("context", "")
    return ips


DEFAULT_IOCS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "iocs", "nemesiis_iocs.csv")


def scan(paths: Iterable[str], ioc_file: Optional[str] = DEFAULT_IOCS) -> List[Finding]:
    findings: List[Finding] = []
    ioc_ips = load_ioc_ips(ioc_file)
    for path in iter_log_files(paths):
        for lineno, rec in parse_w3c(path):
            stem = rec.get("cs-uri-stem", "")
            query = rec.get("cs-uri-query", "")
            score, reasons = analyze_uri(stem, query)

            ua = rec.get("cs(User-Agent)", "-")
            other = unquote(" ".join([ua, rec.get("cs(Referer)", ""), rec.get("cs(Cookie)", "")]))
            if RE_MARKER.search(other) or RE_VB_CODE.search(other):
                score += 40
                reasons.append("marcador NemesIIS ou codigo VB no User-Agent/Referer/Cookie")

            cip = rec.get("c-ip", "")
            if cip in ioc_ips:
                score += 30
                reasons.append(f"IP de origem na lista de IOCs: {ioc_ips[cip]}")

            if score == 0:
                continue

            if ua in ("", "-"):
                score += 5
                reasons.append("sem User-Agent")

            status = rec.get("sc-status", "")
            ts = f"{rec.get('date', '')} {rec.get('time', '')}".strip()
            findings.append(
                Finding(
                    file=path,
                    line=lineno,
                    timestamp=ts,
                    client_ip=rec.get("c-ip", ""),
                    method=rec.get("cs-method", ""),
                    uri=stem if query in ("", "-") else f"{stem}?{query}",
                    status=status,
                    user_agent=ua,
                    score=score,
                    reasons=reasons,
                )
            )
    correlate_bursts(findings)
    for f in findings:
        f.severity = severity_for(f.score)
    return findings


def _parse_ts(ts: str) -> Optional[datetime]:
    try:
        return datetime.strptime(ts, "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None


def correlate_bursts(findings: List[Finding], window_seconds: int = 3) -> None:
    """Marca rajadas do mesmo IP testando pastas WinSxS diferentes.

    O exploit precisa acertar o nome da pasta do aspnet_webadmin, que muda
    conforme a build do Windows. Por isso o atacante costuma mandar varias
    requisicoes quase iguais em sequencia, e normalmente so a ultima acerta.
    """
    by_ip: Dict[str, List[Finding]] = defaultdict(list)
    for f in findings:
        if RE_WINSXS.search(unquote(f.uri)):
            by_ip[f.client_ip].append(f)

    for ip, items in by_ip.items():
        items.sort(key=lambda x: x.timestamp)
        for i, current in enumerate(items):
            t0 = _parse_ts(current.timestamp)
            if t0 is None:
                continue
            folders = set()
            group = []
            for other in items[i:]:
                t1 = _parse_ts(other.timestamp)
                if t1 is None or (t1 - t0).total_seconds() > window_seconds:
                    break
                m = RE_WINSXS_FOLDER.search(unquote(other.uri))
                if m:
                    folders.add(m.group(1).lower())
                group.append(other)
            if len(folders) >= 2:
                for g in group:
                    if not any(r.startswith("rajada:") for r in g.reasons):
                        g.reasons.append(
                            f"rajada: {len(folders)} pastas WinSxS diferentes em ate "
                            f"{window_seconds}s vindas do mesmo IP")
                        g.score += 15

    # Leitura de o_XXXXXX.txt pelo mesmo IP que mirou o WinSxS fecha o ciclo
    # do loader em duas etapas (um pedido executa, outro le a saida).
    for f in findings:
        if f.client_ip in by_ip and any("o_XXXXXX" in r for r in f.reasons):
            f.reasons.append("mesmo IP que mirou o WinSxS leu o arquivo de saida")
            f.score += 40


def print_report(findings: List[Finding], min_score: int) -> None:
    shown = [f for f in findings if f.score >= min_score]
    if not shown:
        print("Nenhum indicio de NemesIIS encontrado com a pontuacao minima informada.")
        return

    shown.sort(key=lambda f: (-f.score, f.timestamp))
    for f in shown:
        print(f"[{f.severity.upper():7}] score={f.score:3} {f.timestamp} {f.client_ip} "
              f"{f.method} status={f.status}")
        print(f"          arquivo: {f.file}:{f.line}")
        uri = f.uri if len(f.uri) <= 160 else f.uri[:157] + "..."
        print(f"          uri: {uri}")
        for r in f.reasons:
            print(f"            * {r}")
        print()

    per_ip: Dict[str, int] = defaultdict(int)
    for f in shown:
        per_ip[f.client_ip] += 1
    print("Resumo por IP de origem:")
    for ip, count in sorted(per_ip.items(), key=lambda x: -x[1]):
        print(f"  {ip:40} {count} requisicoes suspeitas")
    print()
    print("Lembrete: status 404 ou 500 nao descarta exploracao. Confira no host se o "
          "w3wp.exe abriu vbc.exe, cmd.exe ou powershell.exe no mesmo horario.")


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        description="Caca sinais do NemesIIS (CVE-2026-142748) em logs do IIS.")
    ap.add_argument("paths", nargs="+", help="arquivos .log/.log.gz ou pastas de logs")
    ap.add_argument("--min-score", type=int, default=20,
                    help="pontuacao minima para exibir (padrao 20)")
    ap.add_argument("--json", metavar="ARQUIVO", help="grava os achados em JSON")
    ap.add_argument("--csv", metavar="ARQUIVO", help="grava os achados em CSV")
    ap.add_argument("--iocs", metavar="ARQUIVO", default=DEFAULT_IOCS,
                    help="CSV de IOCs (padrao: iocs/nemesiis_iocs.csv)")
    ap.add_argument("--version", action="version", version=__version__)
    args = ap.parse_args(argv)

    findings = scan(args.paths, args.iocs)
    print_report(findings, args.min_score)

    selected = [f for f in findings if f.score >= args.min_score]
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump([asdict(f) for f in selected], fh, ensure_ascii=False, indent=2)
    if args.csv:
        with open(args.csv, "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["severidade", "score", "timestamp", "ip", "metodo", "status",
                        "uri", "user_agent", "motivos", "arquivo", "linha"])
            for f in selected:
                w.writerow([f.severity, f.score, f.timestamp, f.client_ip, f.method,
                            f.status, f.uri, f.user_agent, " | ".join(f.reasons),
                            f.file, f.line])

    return 2 if any(f.severity in ("critica", "alta") for f in selected) else 0


if __name__ == "__main__":
    sys.exit(main())
