"""Temporary-access web relay.

Landing site (https://RELAY_DOMAIN): login, add a site for a limited time, list active sites.
Each active site is served at https://<encoded-host>.RELAY_DOMAIN  (reddit.com -> reddit-com.RELAY_DOMAIN).
/git/... forwards git clone/pull/push to github.com.

Security model:
  * everything needs the shared key (session cookie) except the login page itself
  * destinations must resolve ONLY to public IPs, and the connection is pinned to the
    IP that was checked (no DNS-rebinding, no reaching your LAN / Docker network)
  * only hosts the user added (and their subdomains) can be reached, and only until expiry
"""
import asyncio
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import socket
import time
from pathlib import Path
from urllib.parse import quote

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, PlainTextResponse, RedirectResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles

RELAY_KEY = os.environ.get("RELAY_KEY", "")
RELAY_DOMAIN = os.environ.get("RELAY_DOMAIN", "").lower().strip(".")
MAX_HOURS = int(os.environ.get("MAX_HOURS", "24"))
MAX_SITES = int(os.environ.get("MAX_SITES", "60"))
MAX_REWRITE_BYTES = 15_000_000
DATA = Path(os.environ.get("DATA_DIR", "./data"))
DATA.mkdir(parents=True, exist_ok=True)
SITES_FILE = DATA / "sites.json"

if len(RELAY_KEY) < 20 or not RELAY_DOMAIN:
    raise SystemExit("Set RELAY_KEY (20+ random chars) and RELAY_DOMAIN (e.g. example.com).")

SECRET = hashlib.sha256(b"session:" + RELAY_KEY.encode()).digest()
app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
client = httpx.AsyncClient(
    timeout=httpx.Timeout(30, read=600),
    follow_redirects=False,
    trust_env=False,
    limits=httpx.Limits(max_keepalive_connections=0),  # never reuse a connection across hosts
)

# ---------------------------------------------------------------- site store
sites = {}  # domain -> {"exp": epoch, "root": bool}
try:
    sites = json.loads(SITES_FILE.read_text())
except Exception:
    pass


def save():
    tmp = SITES_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(sites))
    tmp.replace(SITES_FILE)


def prune():
    now = time.time()
    dead = [d for d, v in sites.items() if v["exp"] <= now]
    for d in dead:
        del sites[d]
    if dead:
        save()


def host_allowed(host):
    prune()
    host = host.lower()
    return any(host == d or host.endswith("." + d) for d in sites)


# Extra domains a site needs to actually work. Added automatically with the same expiry.
BUNDLES = {
    "reddit.com": ["redditstatic.com", "redditmedia.com", "redd.it"],
    "github.com": ["githubassets.com", "githubusercontent.com"],
}

# hostname <-> single DNS label:  '-' -> '--', '.' -> '-'
def enc(host):
    return host.replace("-", "--").replace(".", "-")


def dec(label):
    return label.replace("--", "\0").replace("-", ".").replace("\0", "-")


DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9-]{1,63}\.)+[a-z]{2,24}$")
BLOCKED_SUFFIX = (".local", ".localhost", ".internal", ".lan", ".home", ".corp", ".intranet", ".arpa")


def norm(v):
    v = re.sub(r"^https?://", "", (v or "").strip().lower())
    v = re.split(r"[/?#]", v)[0].split(":")[0].strip(".")
    return v


async def resolve(host):
    """Return one public IP for host, or None if it doesn't resolve or ANY answer is non-public."""
    try:
        infos = await asyncio.get_running_loop().getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    except OSError:
        return None
    ips = []
    for info in infos:
        try:
            ip = ipaddress.ip_address(info[4][0].split("%")[0])
        except ValueError:
            return None
        if not ip.is_global:
            return None
        ips.append(ip)
    ips.sort(key=lambda i: i.version)  # prefer IPv4
    return str(ips[0]) if ips else None


# ---------------------------------------------------------------- sessions
def make_session():
    exp = str(int(time.time()) + 7 * 86400)
    return exp + "." + hmac.new(SECRET, exp.encode(), "sha256").hexdigest()


def valid_session(request):
    try:
        exp, sig = request.cookies.get("relay_session", "").split(".")
        good = hmac.new(SECRET, exp.encode(), "sha256").hexdigest()
        return secrets.compare_digest(sig, good) and int(exp) > time.time()
    except Exception:
        return False


fails = {}


def client_ip(request):
    return request.headers.get("cf-connecting-ip") or (request.client.host if request.client else "?")


def need_session(request):
    if not valid_session(request):
        raise HTTPException(401)


def check_origin(request):
    o = request.headers.get("origin")
    if o and o != f"https://{RELAY_DOMAIN}":
        raise HTTPException(403)


# ---------------------------------------------------------------- URL rewriting
URL_RE = re.compile(
    r"(?P<scheme>https?:)?(?P<sl>\\?/\\?/)(?P<host>[A-Za-z0-9][A-Za-z0-9.-]*\.[A-Za-z]{2,24})(?![A-Za-z0-9-]|\.[A-Za-z0-9])"
)
REL_RE = re.compile(r"https://([a-z0-9-]+)\." + re.escape(RELAY_DOMAIN), re.I)


def rewrite(text):
    def sub(m):
        host = m.group("host").lower()
        if host == RELAY_DOMAIN or host.endswith("." + RELAY_DOMAIN) or not host_allowed(host):
            return m.group(0)
        label = enc(host)
        if len(label) > 63:
            return m.group(0)
        return f"{m.group('scheme') or 'https:'}{m.group('sl')}{label}.{RELAY_DOMAIN}"

    return URL_RE.sub(sub, text)


def to_real(value):
    return REL_RE.sub(lambda m: "https://" + dec(m.group(1).lower()), value)


TEXT_TYPES = {
    "text/html", "text/css", "text/javascript", "application/javascript", "application/x-javascript",
    "application/json", "application/manifest+json", "application/xml", "text/xml",
    "application/xhtml+xml", "image/svg+xml", "application/rss+xml", "application/atom+xml",
}
REQ_DROP = {
    "host", "connection", "keep-alive", "transfer-encoding", "te", "upgrade", "proxy-authorization",
    "proxy-authenticate", "trailers", "x-relay-key", "cf-connecting-ip", "cf-ray", "cf-visitor",
    "cf-ipcountry", "x-forwarded-for", "x-forwarded-proto", "x-forwarded-host", "x-real-ip", "cdn-loop",
}
RESP_DROP = {
    "content-length", "transfer-encoding", "connection", "keep-alive", "set-cookie",
    "content-security-policy", "content-security-policy-report-only", "strict-transport-security",
    "x-frame-options", "cross-origin-embedder-policy", "cross-origin-opener-policy",
    "cross-origin-resource-policy", "permissions-policy", "report-to", "nel", "alt-svc",
}


async def send_upstream(request, real, headers, path_qs):
    ip = await resolve(real)
    if not ip:
        raise HTTPException(403, "destination not allowed")
    host_ip = f"[{ip}]" if ":" in ip else ip
    req = client.build_request(
        request.method,
        f"https://{host_ip}{path_qs}",
        headers=headers,
        content=request.stream() if request.method not in ("GET", "HEAD") else None,
        extensions={"sni_hostname": real},  # TLS is verified against the real hostname
    )
    try:
        return await client.send(req, stream=True)
    except httpx.HTTPError:
        raise HTTPException(502, "upstream error")


def raw_path_qs(request):
    p = request.scope.get("raw_path", request.url.path.encode()).decode()
    q = request.scope.get("query_string", b"").decode()
    return p + ("?" + q if q else "")


def fwd_headers(request, real, identity=True):
    h = {k: v for k, v in request.headers.items() if k.lower() not in REQ_DROP | {"cookie", "referer", "origin", "accept-encoding"}}
    h["host"] = real
    if identity:
        h["accept-encoding"] = "identity"
    elif "accept-encoding" in request.headers:
        h["accept-encoding"] = request.headers["accept-encoding"]
    cookie = "; ".join(p for p in request.headers.get("cookie", "").split("; ") if not p.startswith("relay_session="))
    if cookie:
        h["cookie"] = cookie  # our own session cookie is never sent to a proxied site
    for name in ("referer", "origin"):
        if request.headers.get(name):
            h[name] = to_real(request.headers[name])
    return h


async def stream_body(r):
    try:
        async for chunk in r.aiter_raw():
            yield chunk
    finally:
        await r.aclose()


async def proxy(request, host):
    if not valid_session(request):
        nxt = f"https://{host}{raw_path_qs(request)}"
        return RedirectResponse(f"https://{RELAY_DOMAIN}/?next=" + quote(nxt, safe=""), 302)
    label = host[: -len(RELAY_DOMAIN) - 1]
    real = dec(label)
    if "." in label or not host_allowed(real):
        return PlainTextResponse("This site isn't active on the relay (not added yet, or its time ran out).", 404)

    r = await send_upstream(request, real, fwd_headers(request, real), raw_path_qs(request))
    ctype = r.headers.get("content-type", "").split(";")[0].strip().lower()
    textual = ctype in TEXT_TYPES or ctype.endswith("+json") or ctype.endswith("+xml")
    try:
        length = int(r.headers.get("content-length", "0") or 0)
    except ValueError:
        length = 0

    out = {k: v for k, v in r.headers.items() if k.lower() not in RESP_DROP}
    for k in ("location", "link", "refresh"):
        if k in out:
            out[k] = rewrite(out[k])
    cookies = [re.sub(r";\s*domain=[^;]*", "", c, flags=re.I) for c in r.headers.get_list("set-cookie")]

    if textual and request.method != "HEAD" and length <= MAX_REWRITE_BYTES:
        body = await r.aread()  # httpx decodes any content-encoding for us
        await r.aclose()
        text = rewrite(body.decode(r.encoding or "utf-8", errors="replace"))
        out.pop("content-encoding", None)
        out["content-type"] = re.sub(r";\s*charset=[^;]*", "", r.headers["content-type"]) + "; charset=utf-8"
        resp = Response(text.encode("utf-8"), status_code=r.status_code, headers=out)
    else:
        resp = StreamingResponse(stream_body(r), status_code=r.status_code, headers=out)
    for c in cookies:
        resp.headers.append("set-cookie", c)
    return resp


@app.middleware("http")
async def by_host(request: Request, call_next):
    host = request.headers.get("host", "").split(":")[0].lower()
    if host.endswith("." + RELAY_DOMAIN):
        return await proxy(request, host)
    if host != RELAY_DOMAIN:
        return PlainTextResponse("not found", 404)
    return await call_next(request)


# ---------------------------------------------------------------- landing API
@app.post("/api/login")
async def login(request: Request):
    check_origin(request)
    ip, now = client_ip(request), time.time()
    recent = [t for t in fails.get(ip, []) if now - t < 600]
    if len(recent) >= 10:
        raise HTTPException(429, "too many attempts")
    try:
        key = str((await request.json()).get("key", ""))
    except Exception:
        raise HTTPException(400)
    if not secrets.compare_digest(key.encode(), RELAY_KEY.encode()):
        fails[ip] = recent + [now]
        raise HTTPException(403, "wrong key")
    resp = JSONResponse({"ok": True})
    resp.set_cookie("relay_session", make_session(), max_age=7 * 86400, domain=RELAY_DOMAIN,
                    secure=True, httponly=True, samesite="lax")
    return resp


@app.post("/api/logout")
async def logout(request: Request):
    check_origin(request)
    resp = JSONResponse({"ok": True})
    resp.delete_cookie("relay_session", domain=RELAY_DOMAIN)
    return resp


@app.get("/api/sites")
async def list_sites(request: Request):
    need_session(request)
    prune()
    now = time.time()
    return {
        "max_hours": MAX_HOURS,
        "sites": [
            {"domain": d, "url": f"https://{enc(d)}.{RELAY_DOMAIN}/", "secs_left": int(v["exp"] - now)}
            for d, v in sorted(sites.items()) if v["root"]
        ],
    }


@app.post("/api/sites")
async def add_site(request: Request):
    need_session(request)
    check_origin(request)
    body = await request.json()
    domain = norm(body.get("domain"))
    try:
        hours = max(1, min(MAX_HOURS, int(body.get("hours", 1))))
    except (TypeError, ValueError):
        hours = 1
    if not DOMAIN_RE.match(domain) or domain.endswith(BLOCKED_SUFFIX) or domain == RELAY_DOMAIN or domain.endswith("." + RELAY_DOMAIN):
        raise HTTPException(400, "That doesn't look like a valid public domain.")
    prune()
    if len(sites) >= MAX_SITES and domain not in sites:
        raise HTTPException(429, "Too many active sites; remove one first.")
    if not await resolve(domain):
        raise HTTPException(400, "Couldn't resolve that domain to a public address.")
    exp = time.time() + hours * 3600
    sites[domain] = {"exp": exp, "root": True}
    for key, extra in BUNDLES.items():
        if domain == key or domain.endswith("." + key):
            for e in extra:
                if e not in sites or not sites[e]["root"]:
                    sites[e] = {"exp": exp, "root": False}
    save()
    return {"ok": True}


@app.delete("/api/sites/{domain}")
async def remove_site(domain: str, request: Request):
    need_session(request)
    check_origin(request)
    sites.pop(domain.lower(), None)
    save()
    return {"ok": True}


# ---------------------------------------------------------------- git relay (github.com only)
GIT_PATH = re.compile(r"^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}/(info/refs|git-upload-pack|git-receive-pack)$")


@app.api_route("/git/{path:path}", methods=["GET", "POST"])
async def git_relay(path: str, request: Request):
    # 403 rather than 401 so git doesn't prompt for / send the wrong credentials.
    if not secrets.compare_digest(request.headers.get("x-relay-key", "").encode(), RELAY_KEY.encode()):
        raise HTTPException(403)
    if not GIT_PATH.match(path):
        raise HTTPException(404)
    q = request.scope.get("query_string", b"").decode()
    r = await send_upstream(request, "github.com", fwd_headers(request, "github.com", identity=False),
                            "/" + path + ("?" + q if q else ""))
    out = {k: v for k, v in r.headers.items() if k.lower() not in RESP_DROP}
    loc = out.get("location", "")
    if loc.startswith("https://github.com/"):
        out["location"] = "/git/" + loc[len("https://github.com/"):]
    return StreamingResponse(stream_body(r), status_code=r.status_code, headers=out)


app.mount("/", StaticFiles(directory="static", html=True), name="static")
