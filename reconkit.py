#!/usr/bin/env python3
"""
reconkit - recon com escopo para bug bounty (Linux, só biblioteca padrão).

Fases:
  1. Subdomínios: crt.sh (passivo) + brute force DNS com wordlist
  2. Scan de portas TCP (connect) em IPs permitidos pelo escopo
  3. Probe HTTP/HTTPS (GET /) com título, server e status
  4. Descoberta de endpoints de API expostos (somente GET, sem auth)

Regras de segurança embutidas:
  - Todo alvo é checado contra o arquivo de escopo ANTES de qualquer request.
  - Redirects para fora do escopo não são seguidos.
  - Portas só são escaneadas em IPs listados no escopo (use --scan-resolved
    se o alvo for dono do IP resolvido, senão pode ser CDN de terceiro).
  - Rate limit global (--rps) para DNS e HTTP.
  - Nenhum payload de exploração: só GET e conexões TCP.
"""
import argparse
import asyncio
import hashlib
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import sys
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from urllib.parse import urlparse

VERSION = "0.1.0"
DEFAULT_UA = "reconkit/0.1 (bug bounty recon)"

BANNER = r"""
 ____  _____ ____ ___  _   _ _  ___ _____
|  _ \| ____/ ___/ _ \| \ | | |/ / |_   _|
| |_) |  _|| |  | | | |  \| | ' /    | |
|  _ <| |__| |__| |_| | |\  | . \    | |
|_| \_\_____\____\___/|_| \_|_|\_\   |_|
"""

TOP_PORTS = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 389, 443, 445,
             465, 587, 636, 993, 995, 1433, 1521, 2049, 2375, 2376, 3000, 3306,
             3389, 4443, 5000, 5432, 5601, 5672, 5900, 6379, 8000, 8008, 8080,
             8081, 8443, 8888, 9000, 9042, 9090, 9200, 9300, 10250, 11211, 27017]

WEB_TLS = {443, 4443, 8443, 9443}
WEB_PLAIN = {80, 3000, 5000, 8000, 8008, 8080, 8081, 8888, 9000}

API_PATHS = [
    "/api", "/api/", "/api/v1", "/api/v2", "/api/v3", "/v1", "/v2", "/rest",
    "/graphql", "/swagger.json", "/openapi.json", "/api/openapi.json",
    "/api/swagger", "/swagger/v1/swagger.json", "/v2/api-docs", "/v3/api-docs",
    "/api-docs", "/docs", "/redoc", "/api/health", "/health", "/status",
    "/actuator", "/actuator/health", "/actuator/env", "/metrics",
    "/.well-known/openid-configuration", "/api/me", "/api/config",
]

SUB_WORDLIST = [
    "www", "mail", "api", "api-dev", "api-staging", "dev", "staging", "stage",
    "test", "qa", "uat", "preprod", "sandbox", "demo", "beta", "new", "old",
    "admin", "portal", "app", "internal", "intranet", "vpn", "git", "gitlab",
    "jenkins", "ci", "grafana", "kibana", "status", "docs", "help", "support",
    "static", "cdn", "assets", "img", "media", "auth", "sso", "login", "id",
    "accounts", "dashboard", "panel", "m", "mobile", "backup", "db", "shop",
    "store", "blog", "forum", "files", "upload", "s3", "graphql", "swagger",
    "v1", "v2", "ftp", "smtp", "ns1", "ns2", "mx",
]


# --------------------------------------------------------------------------
# Escopo
# --------------------------------------------------------------------------
class Scope:
    """
    Formato do arquivo de escopo (uma entrada por linha, '#' comenta):
      example.com        -> somente este host exato
      *.example.com      -> subdomínios de example.com (apex NÃO incluído)
      10.0.0.0/24        -> IPs/CIDR
      !blog.example.com  -> exclusão (tem prioridade sobre as inclusões)
    Um alvo '*.x' listado em -t/-i é usado só para enumerar subdomínios.
    """

    def __init__(self, path):
        self.exact, self.wild, self.nets = set(), set(), []
        self.excl_exact, self.excl_wild, self.excl_nets = set(), set(), []
        if not os.path.isfile(path):
            raise SystemExit(f"[x] arquivo de escopo não encontrado: {path}")
        with open(path, encoding="utf-8") as f:
            for raw in f:
                line = raw.split("#", 1)[0].strip().lower()
                if not line:
                    continue
                neg = line.startswith("!")
                if neg:
                    line = line[1:].strip()
                self._add(line, neg)
        if not (self.exact or self.wild or self.nets):
            raise SystemExit("[x] arquivo de escopo vazio")

    def _add(self, entry, neg):
        try:
            net = ipaddress.ip_network(entry, strict=False)
            (self.excl_nets if neg else self.nets).append(net)
            return
        except ValueError:
            pass
        if entry.startswith("*."):
            (self.excl_wild if neg else self.wild).add(entry[2:])
        else:
            (self.excl_exact if neg else self.exact).add(entry)

    def is_base(self, host):
        return host in self.wild

    def ip_in_scope(self, ip):
        addr = ipaddress.ip_address(ip)
        return (any(addr in n for n in self.nets)
                and not any(addr in n for n in self.excl_nets))

    def allowed(self, host):
        host = host.lower().rstrip(".")
        try:
            ip = ipaddress.ip_address(host)
            return self.ip_in_scope(ip)
        except ValueError:
            pass
        if host in self.excl_exact or any(host.endswith("." + w) for w in self.excl_wild):
            return False
        if host in self.exact:
            return True
        return any(host.endswith("." + w) for w in self.wild)


def is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def normalize(t):
    t = t.strip().lower()
    if "://" in t:
        t = urlparse(t).hostname or ""
    return t.strip().rstrip("/").rstrip(".")


# --------------------------------------------------------------------------
# Rate limit e HTTP
# --------------------------------------------------------------------------
class Limiter:
    def __init__(self, rps):
        self.interval = 1.0 / rps if rps and rps > 0 else 0.0
        self.lock = threading.Lock()
        self.next_slot = 0.0

    def wait(self):
        if not self.interval:
            return
        with self.lock:
            now = time.monotonic()
            slot = max(now, self.next_slot)
            self.next_slot = slot + self.interval
        time.sleep(slot - now)


def build_opener(scope):
    class ScopedRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            host = urlparse(newurl).hostname or ""
            if scope.allowed(host):
                return super().redirect_request(req, fp, code, msg, headers, newurl)
            return None  # não segue redirect para fora do escopo

    return urllib.request.build_opener(ScopedRedirect)


def fetch(opener, url, timeout, headers, limiter, max_bytes=8192):
    """Retorna (status, headers_lower, body) ou (None, {}, b'') em erro."""
    if limiter:
        limiter.wait()
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with opener.open(req, timeout=timeout) as r:
            return r.status, {k.lower(): v for k, v in r.headers.items()}, r.read(max_bytes)
    except urllib.error.HTTPError as e:
        try:
            body = e.read(max_bytes)
        except Exception:
            body = b""
        return e.code, {k.lower(): v for k, v in e.headers.items()}, body
    except (urllib.error.URLError, OSError, ValueError, http.client.HTTPException):
        return None, {}, b""


def title_of(body):
    m = re.search(rb"<title[^>]*>(.*?)</title>", body, re.I | re.S)
    return m.group(1).decode("utf-8", "ignore").strip()[:120] if m else ""


# --------------------------------------------------------------------------
# Subdomínios
# --------------------------------------------------------------------------
def crtsh(domain, timeout):
    req = urllib.request.Request(
        f"https://crt.sh/?q=%25.{domain}&output=json",
        headers={"User-Agent": DEFAULT_UA})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        rows = json.loads(r.read().decode("utf-8", "ignore") or "[]")
    names = set()
    for row in rows:
        for n in str(row.get("name_value", "")).splitlines():
            n = n.strip().lower().lstrip("*.")
            if n.endswith("." + domain):
                names.add(n)
    return names


def resolve(host):
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
        return sorted({i[4][0] for i in infos})
    except (socket.gaierror, UnicodeError, OSError):
        return []


def load_words(path):
    with open(path, encoding="utf-8", errors="ignore") as f:
        return [l.strip() for l in f if l.strip() and not l.startswith("#")]


def enumerate_subs(base, args, limiter):
    found = set()
    try:
        names = crtsh(base, args.timeout + 20)
        found |= names
        print(f"[+] crt.sh {base}: {len(names)} nomes")
    except Exception as e:
        print(f"[!] crt.sh falhou para {base}: {e}")

    if not args.no_brute:
        probe = f"reconkit-{os.urandom(5).hex()}.{base}"
        if resolve(probe):
            print(f"[!] {base} tem DNS wildcard; brute force desativado")
        else:
            words = load_words(args.wordlist) if args.wordlist else SUB_WORDLIST

            def try_word(w):
                limiter.wait()
                h = f"{w}.{base}"
                return h if resolve(h) else None

            with ThreadPoolExecutor(args.threads) as ex:
                for h in ex.map(try_word, words):
                    if h:
                        found.add(h)
    return {s for s in found if s.endswith("." + base)}


# --------------------------------------------------------------------------
# Portas
# --------------------------------------------------------------------------
async def _probe_port(ip, port, timeout, sem):
    async with sem:
        try:
            _, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
            writer.close()
            return port
        except (asyncio.TimeoutError, OSError):
            return None


async def portscan(ip, ports, timeout, concurrency):
    sem = asyncio.Semaphore(concurrency)
    res = await asyncio.gather(*(_probe_port(ip, p, timeout, sem) for p in ports))
    return sorted(p for p in res if p)


def parse_ports(spec):
    if spec in ("top", ""):
        return TOP_PORTS
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            a, b = part.split("-", 1)
            ports.update(range(int(a), int(b) + 1))
        elif part:
            ports.add(int(part))
    return sorted(p for p in ports if 1 <= p <= 65535)


# --------------------------------------------------------------------------
# Web e API
# --------------------------------------------------------------------------
def hostpart(host):
    return f"[{host}]" if ":" in host else host


def web_candidates(host, open_ports):
    # Qualquer porta aberta é candidata (HTTP ou HTTPS conforme a lista conhecida).
    ports = set(open_ports or [])
    if not ports:
        ports = {443, 80}
    urls = []
    for p in sorted(ports):
        scheme = "https" if p in WEB_TLS else "http"
        default = (scheme == "https" and p == 443) or (scheme == "http" and p == 80)
        suffix = "" if default else f":{p}"
        urls.append(f"{scheme}://{hostpart(host)}{suffix}")
    return urls


def classify_api(status, headers, body):
    if status is None:
        return None
    text = body[:4096].decode("utf-8", "ignore")
    low = text.lower()
    ctype = headers.get("content-type", "").lower()
    if status in (401, 403):
        return "exige-auth"
    if status == 200:
        if re.search(r'"(swagger|openapi)"\s*:', text) or "swagger-ui" in low or "redoc" in low:
            return "documentacao-exposta"
        if "json" in ctype or text.lstrip()[:1] in ("{", "["):
            return "aberta-sem-auth"
        return None
    if status in (400, 405) and ("graphql" in low or "must provide query" in low):
        return "graphql-provavel"
    return None


def probe_api(opener, base, timeout, headers, limiter):
    found = []
    # Baseline: alguns sites respondem 200 com a mesma página para qualquer rota.
    st, _, body = fetch(opener, base + f"/reconkit-{os.urandom(4).hex()}", timeout, headers, limiter)
    baseline = hashlib.sha256(body[:2048]).hexdigest() if st == 200 else None

    for path in API_PATHS:
        st, h, body = fetch(opener, base + path, timeout, headers, limiter)
        verdict = classify_api(st, h, body)
        if not verdict:
            continue
        if st == 200 and baseline and hashlib.sha256(body[:2048]).hexdigest() == baseline:
            continue  # catch-all, ignora
        found.append({"url": base + path, "status": st, "verdict": verdict,
                      "content_type": h.get("content-type", "")})
    return found


def recon_host(host, args, scope, ports, opener, limiter, headers):
    res = {"ips": [], "scanned_ip": None, "ports": [], "web": [], "api": [], "notes": []}

    ips = [host] if is_ip(host) else resolve(host)
    res["ips"] = ips
    if not ips:
        res["notes"].append("sem resolução DNS")
        return res

    scan_ips = [ip for ip in ips if is_ip(host) or args.scan_resolved or scope.ip_in_scope(ip)]
    open_ports = None
    if not args.no_ports and scan_ips:
        res["scanned_ip"] = scan_ips[0]
        open_ports = asyncio.run(portscan(scan_ips[0], ports, args.port_timeout, args.port_conc))
        res["ports"] = open_ports
    elif not args.no_ports:
        res["notes"].append("IP resolvido fora do escopo de IP: portas não escaneadas "
                            "(use --scan-resolved se o alvo for dono do IP)")

    for url in web_candidates(host, open_ports):
        st, h, body = fetch(opener, url, args.timeout, headers, limiter)
        if st is None:
            continue
        res["web"].append({"url": url, "status": st,
                           "server": h.get("server", ""), "title": title_of(body)})

    if not args.no_api:
        for w in res["web"][:3]:
            res["api"] += probe_api(opener, w["url"], args.timeout, headers, limiter)
    return res


# --------------------------------------------------------------------------
# Saída
# --------------------------------------------------------------------------
def write_outputs(out, meta, results, subs):
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "results.json"), "w", encoding="utf-8") as f:
        json.dump({"meta": meta, "hosts": results}, f, indent=2, ensure_ascii=False)
    with open(os.path.join(out, "subdomains.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(sorted(subs)) + "\n")

    lines = [f"# reconkit {VERSION} - {meta['started']}", ""]
    for host in sorted(results):
        r = results[host]
        lines.append(f"## {host}")
        lines.append(f"- IPs: {', '.join(r.get('ips', [])) or '-'}")
        if r.get("scanned_ip"):
            lines.append(f"- Portas abertas ({r['scanned_ip']}): "
                         f"{', '.join(map(str, r['ports'])) or 'nenhuma'}")
        for w in r.get("web", []):
            lines.append(f"- Web: {w['url']} [{w['status']}] {w['server']} {w['title']}")
        for a in r.get("api", []):
            lines.append(f"- API [{a['verdict']}]: {a['url']} ({a['status']})")
        for n in r.get("notes", []):
            lines.append(f"- Obs: {n}")
        lines.append("")
    with open(os.path.join(out, "summary.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines))


def main():
    ap = argparse.ArgumentParser(description=f"reconkit {VERSION}: recon com escopo para bug bounty")
    ap.add_argument("-s", "--scope", required=True, help="arquivo de escopo")
    ap.add_argument("-t", "--target", action="append", default=[],
                    help="domínio, IP ou *.dominio para enumerar (repetível)")
    ap.add_argument("-i", "--input", help="arquivo com alvos, um por linha")
    ap.add_argument("-o", "--out", default="recon_out", help="pasta de saída")
    ap.add_argument("--no-subs", action="store_true", help="não enumera subdomínios")
    ap.add_argument("--no-brute", action="store_true", help="só crt.sh, sem brute force DNS")
    ap.add_argument("--wordlist", help="wordlist de subdomínios (uma por linha)")
    ap.add_argument("--no-ports", action="store_true", help="não escaneia portas")
    ap.add_argument("--ports", default="top", help="'top', '1-1024' ou '22,80,443'")
    ap.add_argument("--port-conc", type=int, default=100, help="conexões TCP simultâneas")
    ap.add_argument("--port-timeout", type=float, default=1.5)
    ap.add_argument("--scan-resolved", action="store_true",
                    help="escaneia IPs resolvidos mesmo fora do escopo de IP (cuidado com CDN)")
    ap.add_argument("--no-api", action="store_true", help="não procura endpoints de API")
    ap.add_argument("--rps", type=float, default=5, help="requisições DNS/HTTP por segundo")
    ap.add_argument("--threads", type=int, default=20)
    ap.add_argument("--timeout", type=float, default=8, help="timeout HTTP em segundos")
    ap.add_argument("--ua", default=DEFAULT_UA, help="User-Agent (ex.: identifique seu programa)")
    ap.add_argument("-H", "--header", action="append", default=[],
                    help='header extra, ex.: "X-Bug-Bounty: seunome" (repetível)')
    ap.add_argument("--no-banner", action="store_true", help="não mostra o banner")
    args = ap.parse_args()

    if not args.no_banner:
        print(BANNER + f"  v{VERSION}  |  recon com escopo para bug bounty\n")

    scope = Scope(args.scope)
    raw = list(args.target)
    if args.input:
        with open(args.input, encoding="utf-8") as f:
            raw += [l for l in f if l.strip() and not l.lstrip().startswith("#")]

    targets, bases = [], []
    for t in raw:
        t = normalize(t)
        if not t:
            continue
        if scope.is_base(t):
            if t not in bases:
                bases.append(t)
        elif scope.allowed(t):
            if t not in targets:
                targets.append(t)
        else:
            print(f"[!] FORA DO ESCOPO, ignorado: {t}")

    if not targets and not bases:
        raise SystemExit("[x] nenhum alvo válido dentro do escopo")

    headers = {"User-Agent": args.ua, "Accept": "*/*"}
    for h in args.header:
        k, _, v = h.partition(":")
        if k.strip():
            headers[k.strip()] = v.strip()

    limiter = Limiter(args.rps)
    opener = build_opener(scope)
    ports = parse_ports(args.ports)

    hosts, all_subs = list(targets), set()
    for base in bases:
        subs = set() if args.no_subs else enumerate_subs(base, args, limiter)
        print(f"[+] {base}: {len(subs)} subdomínios no escopo")
        all_subs |= subs
        for s in sorted(subs):
            if scope.allowed(s) and s not in hosts:
                hosts.append(s)

    print(f"[+] analisando {len(hosts)} hosts com {args.threads} threads")
    results = {}
    with ThreadPoolExecutor(args.threads) as ex:
        futs = {ex.submit(recon_host, h, args, scope, ports, opener, limiter, headers): h
                for h in hosts}
        for f in as_completed(futs):
            h = futs[f]
            try:
                results[h] = f.result()
            except Exception as e:
                results[h] = {"error": str(e)}
            print(f"    ok {h}")

    meta = {"tool": f"reconkit {VERSION}", "started": datetime.now(timezone.utc).isoformat(),
            "scope_file": os.path.abspath(args.scope), "targets": targets, "bases": bases,
            "rps": args.rps, "ports": args.ports if not args.no_ports else None}
    write_outputs(args.out, meta, results, all_subs)

    withapi = sum(1 for r in results.values() if r.get("api"))
    print(f"[+] concluído: {len(results)} hosts, {len(all_subs)} subdomínios, "
          f"{withapi} hosts com endpoints de API")
    print(f"[+] resultados em: {os.path.abspath(args.out)}")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit("\n[x] interrompido")
