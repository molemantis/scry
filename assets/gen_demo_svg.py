#!/usr/bin/env python3
"""Generate a terminal-style demo SVG for the README using FICTIONAL data.

All hostnames/IPs/ASNs are IETF-reserved-for-documentation values
(RFC 5737 IPs, RFC 5398 AS numbers) against a made-up domain, so no real
company is depicted.
"""
from html import escape

# Palette (matches scry's terminal colors)
COL = {
    "h": "#56b6c2",   # cyan headers
    "k": "#e5c07b",   # yellow keys
    "g": "#98c379",   # green values
    "d": "#6b7280",   # dim
    "r": "#e06c75",   # red
    "w": "#d4d4d4",   # default text
}

# Each line is a list of (color_key, text) segments.
L = []
def line(*segs): L.append(list(segs))
def blank(): L.append([])

line(("h", "╔══ scry: www.example-shop.com ══╗"))
blank()
line(("h", "== Inferred providers =="))
line(("k", "  DNS              "), ("g", "Cloudflare DNS"))
line(("k", "  CDN / edge       "), ("g", "Fastly (CDN), Fastly (CDN) [x-served-by]"))
line(("k", "  Hosting          "), ("g", "Fastly (CDN)"))
line(("k", "  Email            "), ("g", "Google Workspace"))
line(("k", "  Web stack / CMS  "), ("g", "Next.js (React), nginx"))
line(("k", "  WAF              "), ("g", "Cloudflare"))
blank()
line(("h", "== IP ownership =="))
line(("w", "  203.0.113.10       "), ("d", "AS64496 EXAMPLE-CDN [203.0.113.0/24 US]"))
blank()
line(("h", "== HTTP =="))
line(("w", "  status     200"))
line(("w", "  final url  https://www.example-shop.com/"))
line(("k", "  redirect chain"))
line(("d", "    HTTP/1.1 301 Moved Permanently → https://www.example-shop.com/"))
line(("d", "    HTTP/2 200"))
line(("k", "  notable headers"))
line(("d", "    server: "), ("w", "nginx"))
line(("d", "    x-served-by: "), ("w", "cache-fastly-edge"))
line(("d", "    strict-transport-security: "), ("w", "max-age=31536000; includeSubDomains"))
blank()
line(("h", "== TLS certificate =="))
line(("k", "  subject  "), ("w", "CN=*.example-shop.com"))
line(("k", "  issuer   "), ("w", "C=US, O=Let's Encrypt, CN=R3"))
line(("k", "  expires  "), ("w", "Sep 12 23:59:59 2026 GMT"))
blank()
line(("h", "== Origin discovery (behind CDN) =="))
line(("d", "  (18 extra hostnames mined from CT logs / cert SANs)"))
blank()
line(("k", "  ▸ Likely WEB ORIGINS (direct backend, CDN-bypass risk)"))
line(("g", "  ● origin-www.example-shop.com   198.51.100.20  "), ("d", "AS64500 EXAMPLE-HOSTING"))
line(("r", "      ⚠ EXPOSED: origin served the site directly (HTTP 200, 48210 bytes) — WAF/CDN bypassable"))
line(("g", "  ● web1.example-shop.com         198.51.100.21  "), ("d", "AS64500 EXAMPLE-HOSTING"))
line(("d", "      origin not directly reachable"))
blank()
line(("k", "  ▸ Other EXPOSED INFRASTRUCTURE (off-CDN, not the storefront)"))
line(("k", "  ● vpn.example-shop.com          192.0.2.30   "), ("d", "[remote-access] AS64501 EXAMPLE-CORP"))
line(("k", "  ● mail.example-shop.com         192.0.2.31   "), ("d", "[mail/ftp] Google Workspace"))
line(("k", "  ● staging.example-shop.com      198.51.100.40  "), ("d", "[non-prod] AS64500 EXAMPLE-HOSTING"))
blank()
line(("d", "  ○ on CDN/edge (not origins): api, m, secure, www"))
blank()
line(("h", "== Transit / backbone networks → origin-www.example-shop.com =="))
line(("d", "  (roles are vantage-dependent: run from another location and the your-ISP end will differ)"))
line(("d", "  1. EXAMPLE-ISP-ACCESS          "), ("d", "[your ISP]"))
line(("k", "  2. LEVEL3                      "), ("d", "[transit backbone]"))
line(("g", "  3. EXAMPLE-HOSTING            "), ("d", "[target-side]"))
blank()
line(("h", "== Operating system (best-effort) =="))
line(("k", "  ▸ origin backend (probed directly)"))
line(("g", "    Linux / Unix / macOS / BSD (initial TTL 64) "), ("d", "(origin SSH banner, high confidence)"))
line(("d", "    ssh: origin-www.example-shop.com: SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.4"))
line(("k", "  ▸ public host — CDN edge, not the real backend"))
line(("d", "    Linux / Unix / macOS / BSD (initial TTL 64) (edge ping TTL=56, low confidence)"))
blank()
line(("h", "== Email security =="))
line(("w", "  SPF   "), ("g", "present"))
line(("w", "  DMARC "), ("g", "present"))

# Layout
PAD_X, PAD_TOP = 22, 50
LH, FS = 19, 13.5
CHAR_W = FS * 0.602
width = 1000
height = PAD_TOP + len(L) * LH + 18

out = []
out.append(f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" '
           f'height="{int(height)}" viewBox="0 0 {width} {int(height)}" '
           f'font-family="SFMono-Regular,Menlo,Consolas,monospace" '
           f'font-size="{FS}">')
# window
out.append(f'<rect x="0" y="0" width="{width}" height="{int(height)}" '
           f'rx="10" fill="#1e1e2e"/>')
out.append(f'<rect x="0" y="0" width="{width}" height="34" rx="10" fill="#181825"/>')
out.append(f'<rect x="0" y="20" width="{width}" height="14" fill="#181825"/>')
for i, c in enumerate(("#ff5f56", "#ffbd2e", "#27c93f")):
    out.append(f'<circle cx="{20 + i*20}" cy="17" r="6" fill="{c}"/>')
out.append(f'<text x="{width/2}" y="22" fill="#6b7280" text-anchor="middle" '
           f'font-size="12">scry.py — infrastructure recon (sample data)</text>')

y = PAD_TOP
for segs in L:
    x = PAD_X
    for ck, text in segs:
        out.append(f'<text x="{x:.1f}" y="{y}" fill="{COL[ck]}" '
                   f'xml:space="preserve">{escape(text)}</text>')
        x += len(text) * CHAR_W
    y += LH

out.append("</svg>")
open("scry-demo.svg", "w").write("\n".join(out))
print("wrote scry-demo.svg", int(height), "px tall,", len(L), "lines")
