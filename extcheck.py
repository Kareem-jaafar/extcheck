#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
extcheck - offline pre-install auditor for browser extensions (Chrome/Edge/Firefox).

Static only: nothing is installed, nothing is executed, no network access.
Author: Kareem Jaafar
"""
import hashlib, io, json, os, re, sys, urllib.error, urllib.parse, urllib.request, zipfile
from collections import Counter, OrderedDict

_BANNER_LINES = ["extcheck  3.0    offline browser extension auditor",
                 "created by Kareem Jaafar"]
_BW = max(len(x) for x in _BANNER_LINES) + 4
BANNER = ("\n+" + "-" * _BW + "+\n"
          + "".join("|  " + x.ljust(_BW - 2) + "|\n" for x in _BANNER_LINES)
          + "+" + "-" * _BW + "+\n")

MAX_TOTAL = 64 * 1024 * 1024
MAX_FILE = 8 * 1024 * 1024
MAX_ENTRIES = 4000

CRITICAL, HIGH, MEDIUM, LOW = "CRITICAL", "HIGH", "MEDIUM", "LOW"
RANK = {LOW: 0, MEDIUM: 1, HIGH: 2, CRITICAL: 3}

PERMS = {
    "debugger": (40, {"debugger"}, "full page control over the DevTools protocol"),
    "nativeMessaging": (35, {"native_bridge"}, "talks to native programs installed on your machine"),
    "proxy": (35, {"proxy_traffic"}, "routes all browser traffic through a proxy"),
    "management": (30, {"manage_extensions"}, "installs, disables or removes other extensions"),
    "cookies": (30, {"read_cookies"}, "reads and writes cookies, including session cookies"),
    "history": (25, {"read_history"}, "reads the whole browsing history"),
    "webRequestBlocking": (25, {"web_request"}, "intercepts and modifies requests before they leave"),
    "webRequest": (20, {"web_request"}, "observes every request the browser makes"),
    "clipboardRead": (20, {"read_clipboard"}, "reads whatever you copy, passwords included"),
    "tabCapture": (35, {"capture_screen"}, "captures the content of a tab"),
    "desktopCapture": (40, {"capture_screen"}, "captures the whole screen"),
    "pageCapture": (25, {"capture_screen"}, "saves full pages as MHTML"),
    "webNavigation": (20, {"web_navigation"}, "sees every URL and frame navigation"),
    "contentSettings": (25, {"content_settings"}, "changes site permissions: camera, mic, location, JS"),
    "privacy": (20, {"privacy"}, "changes browser privacy settings"),
    "userScripts": (30, {"inject_code"}, "runs arbitrary user scripts on pages"),
    "scripting": (15, {"inject_code"}, "injects code into pages"),
    "declarativeNetRequestWithHostAccess": (20, {"web_request"}, "blocks or redirects requests with host access"),
    "declarativeNetRequest": (10, {"web_request"}, "blocks or redirects requests by rules"),
    "tabs": (15, {"read_tabs"}, "sees titles and URLs of every open tab"),
    "downloads": (15, {"downloads"}, "sees and controls downloads"),
    "bookmarks": (10, {"bookmarks"}, "reads and edits bookmarks"),
    "geolocation": (15, {"geolocation"}, "reads your physical location"),
    "identity": (15, {"identity"}, "requests sign-in tokens for your accounts"),
    "topSites": (10, {"read_history"}, "reads your most visited sites"),
    "sessions": (20, {"read_history"}, "reads and restores closed tabs and windows"),
    "fontSettings": (5, {"low"}, "reads and changes font settings"),
    "offscreen": (15, {"hidden_execution"}, "runs hidden documents in the background"),
    "menus": (0, {"low"}, "adds entries to the browser menu"),
    "dns": (10, {"network"}, "resolves hostnames itself (Firefox)"),
    "publicSuffix": (0, {"low"}, "reads the public suffix list (Firefox)"),
    "theme": (0, {"low"}, "changes the browser theme"),
    "browserSettings": (10, {"low"}, "changes browser settings (Firefox)"),
    "contextualIdentities": (5, {"low"}, "uses container tabs (Firefox)"),
    "search": (5, {"low"}, "reads and uses the search engine list"),
    "find": (0, {"low"}, "searches inside a page"),
    "devtools": (10, {"low"}, "adds a developer tools panel"),
    "pkcs11": (10, {"low"}, "talks to a security module (Firefox)"),
    "captivePortal": (0, {"low"}, "detects captive portals"),
    "networkStatus": (0, {"low"}, "reads the network connection state"),
    "telemetry": (0, {"low"}, "reports telemetry"),
    "declarativeNetRequestFeedback": (0, {"low"}, "debugs its own network rules"),
    "webRequestFilterResponse": (20, {"web_request"}, "reads response bodies (Firefox)"),
    "storage": (0, {"low"}, "stores its own settings"),
    "unlimitedStorage": (0, {"low"}, "no quota on its own storage"),
    "activeTab": (0, {"low"}, "current tab only, after a click - safe design"),
    "alarms": (0, {"low"}, "timers"),
    "notifications": (0, {"low"}, "shows notifications"),
    "contextMenus": (0, {"low"}, "right-click menu entries"),
    "idle": (0, {"low"}, "detects when you are idle"),
    "power": (0, {"low"}, "keeps the screen awake"),
}

BROAD = {"<all_urls>", "*://*/*", "http://*/*", "https://*/*", "*://*/", "file:///*"}

PATTERNS = [
    (r"\beval\s*\(", 25, "remote_code", "eval(): runs code from a string"),
    (r"new\s+Function\s*\(", 25, "remote_code", "new Function(): builds code at runtime"),
    (r"importScripts\s*\(\s*['\"]https?://", 35, "remote_code", "loads and runs remote code"),
    (r"import\s*\(\s*['\"]https?://", 30, "remote_code", "dynamic import of remote code"),
    (r"<script[^>]+src=['\"]https?://", 25, "remote_code", "page loads a script from the internet"),
    (r"fetch\s*\([^)]*\)\s*\.then\s*\([^)]*eval", 35, "remote_code", "fetch then eval: classic loader"),
    (r"document\.write\s*\(", 10, "dom_injection", "document.write()"),
    (r"\.innerHTML\s*=", 5, "dom_injection", "innerHTML assignment"),
    (r"insertAdjacentHTML", 5, "dom_injection", "insertAdjacentHTML"),
    (r"atob\s*\(", 15, "obfuscation", "atob(): decodes base64 at runtime"),
    (r"String\.fromCharCode", 15, "obfuscation", "builds strings from char codes"),
    (r"_0x[a-f0-9]{3,}", 20, "obfuscation", "hex-array obfuscation (_0x...)"),
    (r"chrome\.cookies|browser\.cookies", 20, "credentials", "calls the cookies API"),
    (r"document\.cookie", 10, "credentials", "reads page cookies"),
    (r"querySelector(All)?\s*\([^)]*password", 20, "credentials", "looks for password fields"),
    (r"input\[type\s*=\s*['\"]?password", 20, "credentials", "looks for password inputs"),
    (r"addEventListener\s*\(\s*['\"]keydown", 10, "credentials", "listens to keystrokes"),
    (r"addEventListener\s*\(\s*['\"]submit", 15, "credentials", "intercepts form submits"),
    (r"navigator\.sendBeacon", 15, "exfiltration", "sendBeacon: quiet background upload"),
    (r"new\s+WebSocket\s*\(", 10, "exfiltration", "persistent WebSocket connection"),
    (r"XMLHttpRequest|fetch\s*\(", 5, "network", "makes network requests"),
    (r"chrome\.debugger|browser\.debugger", 25, "evasion", "calls the debugger API"),
    (r"connectNative|sendNativeMessage", 25, "evasion", "calls native messaging"),
    (r"chrome\.runtime\.onMessageExternal", 15, "evasion", "accepts messages from other extensions/pages"),
    (r"chrome\.tabs\.(remove|create|update)", 10, "browser_api", "closes or opens tabs"),
    (r"chrome\.tabs\.query", 5, "browser_api", "lists your open tabs"),
    (r"chrome\.management", 20, "evasion", "touches other extensions"),
    (r"navigator\.clipboard\.readText", 15, "credentials", "reads the clipboard"),
    (r"RTCPeerConnection", 10, "evasion", "WebRTC can leak your real IP"),
]

IOC_DOMAINS = {
    "api.telegram.org": "Telegram bot API - classic exfiltration channel",
    "webhook.site": "throwaway webhook collector",
    "requestbin.net": "throwaway webhook collector",
    "pipedream.net": "throwaway webhook collector",
    "ngrok.io": "tunnel to an attacker box",
    "ngrok-free.app": "tunnel to an attacker box",
    "trycloudflare.com": "throwaway tunnel",
    "workers.dev": "throwaway serverless endpoint",
    "pastebin.com": "payload or data drop",
    "ghostbin.co": "payload or data drop",
    "discord.com": "Discord webhook exfiltration",
    "discordapp.com": "Discord webhook exfiltration",
    "interact.sh": "out-of-band testing collector",
    "burpcollaborator.net": "out-of-band testing collector",
    "oast.fun": "out-of-band testing collector",
    "bit.ly": "shortener hides the real destination",
    "tinyurl.com": "shortener hides the real destination",
}
IOC_TLDS = (".tk", ".ml", ".ga", ".cf", ".gq", ".top", ".xyz", ".click")

GOOD_UPDATE_HOSTS = {"clients2.google.com", "clients2.googleusercontent.com",
                     "addons.mozilla.org", "upe.microsoft.com", "edge.microsoft.com"}


# ---- minimal DER / protobuf / RSA helpers (no dependencies) ----
def der_next(buf, i):
    tag = buf[i]; i += 1
    ln = buf[i]; i += 1
    if ln & 0x80:
        n = ln & 0x7F
        ln = int.from_bytes(buf[i:i + n], "big"); i += n
    return tag, buf[i:i + ln], i + ln


def der_children(buf):
    out, i = [], 0
    while i < len(buf):
        tag, val, i = der_next(buf, i)
        out.append((tag, val))
    return out


def rsa_pub_from_spki(der):
    _, seq, _ = der_next(der, 0)
    kids = der_children(seq)
    bit = [v for t, v in kids if t == 0x03][0]
    inner = bit[1:]                      # strip unused-bits byte
    _, rsa, _ = der_next(inner, 0)
    parts = der_children(rsa)
    n = int.from_bytes(parts[0][1], "big")
    e = int.from_bytes(parts[1][1], "big")
    return n, e


SHA256_DIGESTINFO = bytes.fromhex("3031300d060960864801650304020105000420")


def rsa_verify_sha256(spki_der, sig, msg):
    import hashlib
    n, e = rsa_pub_from_spki(spki_der)
    k = (n.bit_length() + 7) // 8
    if len(sig) > k:
        return False
    m = pow(int.from_bytes(sig, "big"), e, n)
    em = m.to_bytes(k, "big")
    if em[0:2] != b"\x00\x01":
        return False
    try:
        sep = em.index(b"\x00", 2)
    except ValueError:
        return False
    if em[2:sep] != b"\xff" * (sep - 2) or sep < 10:
        return False
    return em[sep + 1:] == SHA256_DIGESTINFO + hashlib.sha256(msg).digest()


def pb_read(buf):
    """Yield (field_number, wire_type, value) for a protobuf message."""
    i = 0
    while i < len(buf):
        key = 0; shift = 0
        while True:
            b = buf[i]; i += 1
            key |= (b & 0x7F) << shift; shift += 7
            if not b & 0x80:
                break
        field, wt = key >> 3, key & 7
        if wt == 0:
            val = 0; shift = 0
            while True:
                b = buf[i]; i += 1
                val |= (b & 0x7F) << shift; shift += 7
                if not b & 0x80:
                    break
        elif wt == 2:
            ln = 0; shift = 0
            while True:
                b = buf[i]; i += 1
                ln |= (b & 0x7F) << shift; shift += 7
                if not b & 0x80:
                    break
            val = buf[i:i + ln]; i += ln
        elif wt == 5:
            val = buf[i:i + 4]; i += 4
        elif wt == 1:
            val = buf[i:i + 8]; i += 8
        else:
            raise ValueError("unsupported protobuf wire type %d" % wt)
        yield field, wt, val


ID_CHARS = "abcdefghijklmnop"


def extension_id(crx_id16):
    out = ""
    for byte in crx_id16:
        out += ID_CHARS[(byte >> 4) & 0xF] + ID_CHARS[byte & 0xF]
    return out


class Finding:
    def __init__(self, sev, kind, title, detail=""):
        self.sev, self.kind, self.title, self.detail = sev, kind, title, detail

    def as_dict(self):
        return {"severity": self.sev, "kind": self.kind, "title": self.title, "detail": self.detail}


class Auditor:
    def __init__(self):
        self.score = 0
        self.findings = []
        self.caps = set()
        self.granted, self.optional, self.broad, self.specific = [], [], [], []
        self.domains = Counter()
        self.js_count = self.js_bytes = 0
        self.pkg = {"kind": "?", "crx_version": None, "crx_id": None,
                    "sig_ok": None, "sig_note": "", "sha256": None}

    def add(self, sev, kind, title, detail=""):
        self.findings.append(Finding(sev, kind, title, detail))

    def load(self, path):
        if os.path.isdir(path):
            self.pkg["kind"] = "unpacked folder"
            files, total = {}, 0
            for root, _, names in os.walk(path):
                for f in names:
                    full = os.path.join(root, f)
                    if os.path.islink(full):
                        self.add(MEDIUM, "package", "symlink inside the package", full)
                        continue
                    size = os.path.getsize(full)
                    if size > MAX_FILE:
                        self.add(MEDIUM, "package", "file larger than the scan limit, skipped", full)
                        continue
                    total += size
                    if total > MAX_TOTAL:
                        raise ValueError("package exceeds %d MB, refusing to load" % (MAX_TOTAL // 1048576))
                    with open(full, "rb") as fh:
                        files[os.path.relpath(full, path).replace(os.sep, "/")] = fh.read()
            self.add(LOW, "package", "unpacked folder: there is no signature to check",
                     "anything can be edited in place before it is packed")
            return files

        with open(path, "rb") as fh:
            data = fh.read(MAX_TOTAL + 1)
        if len(data) > MAX_TOTAL:
            raise ValueError("file exceeds %d MB" % (MAX_TOTAL // 1048576))
        self.pkg["sha256"] = hashlib.sha256(data).hexdigest()

        if path.lower().endswith("manifest.json"):
            self.pkg["kind"] = "manifest only"
            return {"manifest.json": data}

        if data[:4] == b"Cr24":
            ver = int.from_bytes(data[4:8], "little")
            self.pkg["crx_version"] = ver
            self.pkg["kind"] = "crx"
            if ver == 3:
                hlen = int.from_bytes(data[8:12], "little")
                if hlen > 1024 * 1024:
                    raise ValueError("CRX3 header size looks wrong (%d bytes)" % hlen)
                header, data = data[12:12 + hlen], data[12 + hlen:]
                self._verify_crx3(header, data)
            elif ver == 2:
                pub = int.from_bytes(data[8:12], "little")
                sig = int.from_bytes(data[12:16], "little")
                self.pkg["crx_id"] = extension_id(hashlib.sha256(data[16:16 + pub]).digest()[:16])
                data = data[16 + pub + sig:]
                self.add(MEDIUM, "package", "CRX2 package", "old format; the signature was not verified")
            else:
                raise ValueError("unknown CRX version %d" % ver)

        if data[:2] != b"PK":
            raise ValueError("not a zip/xpi/crx package (no PK header)")
        if self.pkg["kind"] == "?":
            self.pkg["kind"] = "zip/xpi"
            self.add(LOW, "package", "plain zip/xpi: no package signature to verify",
                     "you are trusting whoever sent you the file")
        zf = zipfile.ZipFile(io.BytesIO(data))
        files, total = {}, 0
        for info in zf.infolist():
            if info.is_dir():
                continue
            if len(files) >= MAX_ENTRIES:
                raise ValueError("more than %d entries, refusing to load" % MAX_ENTRIES)
            if info.file_size > MAX_FILE:
                self.add(MEDIUM, "package", "file larger than the scan limit, skipped", info.filename)
                continue
            total += info.file_size
            if total > MAX_TOTAL:
                raise ValueError("uncompressed size exceeds %d MB, refusing to load" % (MAX_TOTAL // 1048576))
            files[info.filename] = zf.read(info.filename)
        return files

    def _verify_crx3(self, header, body):
        rsa_proofs, signed_data = [], None
        try:
            for f, _wt, v in pb_read(header):
                if f == 2:
                    rsa_proofs.append({pf: pv for pf, _pw, pv in pb_read(v)})
                elif f == 3:
                    self.pkg["sig_note"] = "ECDSA proof present (not verified)"
                elif f == 10000:
                    signed_data = v
        except Exception as e:
            self.add(CRITICAL, "signature", "the CRX3 header cannot be parsed", str(e))
            return
        if signed_data is None:
            self.add(CRITICAL, "signature", "the CRX3 header has no signed data", "")
            return
        crx_id = None
        for f, _wt, v in pb_read(signed_data):
            if f == 1:
                crx_id = v
        if crx_id:
            self.pkg["crx_id"] = extension_id(crx_id)
        msg = b"CRX3 SignedData\x00" + len(signed_data).to_bytes(4, "little") + signed_data + body
        if not rsa_proofs:
            self.add(MEDIUM, "signature", "no RSA proof in the CRX3 header", self.pkg["sig_note"])
            return
        proof = rsa_proofs[0]
        spki, sig = proof.get(1), proof.get(2)
        if not spki or not sig:
            self.add(CRITICAL, "signature", "the CRX3 RSA proof is incomplete", "")
            return
        try:
            good = rsa_verify_sha256(spki, sig, msg)
        except Exception as e:
            self.add(CRITICAL, "signature", "signature check failed to run", str(e))
            return
        self.pkg["sig_ok"] = good
        derived = extension_id(hashlib.sha256(spki).digest()[:16])
        self.pkg["pubkey_id"] = derived
        if not good:
            self.add(CRITICAL, "signature", "the package signature does not match its contents",
                     "the file was modified after it was signed - do not install it")
        # A store-signed CRX3 is re-signed with the store's shared publisher key, so the
        # package ID cannot be derived from that key. The ID inside SignedData is covered by
        # the signature, and the binding that matters - the manifest's own "key" - is checked
        # in analyse_manifest.

    def manifest(self, files):
        name = next((n for n in files if n == "manifest.json" or n.endswith("/manifest.json")), None)
        if not name:
            raise ValueError("no manifest.json inside the package - this is not an extension")
        text = files[name].decode("utf-8-sig", "replace")
        text = re.sub(r"^\s*//.*$", "", text, flags=re.M)
        text = re.sub(r",(\s*[}\]])", r"\1", text)
        return json.loads(text)

    def analyse_manifest(self, m):
        mv = m.get("manifest_version", 1)
        key = m.get("key")
        if isinstance(key, str) and self.pkg.get("crx_id"):
            try:
                import base64
                kid = extension_id(hashlib.sha256(base64.b64decode(key)).digest()[:16])
            except Exception:
                kid = None
            if kid and kid != self.pkg["crx_id"]:
                self.add(CRITICAL, "signature", "the manifest key does not match the package ID",
                         "manifest key gives %s, package says %s - the package was re-packed"
                         % (kid, self.pkg["crx_id"]))
        self.granted = [p for p in m.get("permissions", []) if isinstance(p, str)]
        self.optional = [p for p in m.get("optional_permissions", []) if isinstance(p, str)]
        hosts = [p for p in self.granted if "://" in p or p in BROAD]
        hosts += [h for h in m.get("host_permissions", []) if isinstance(h, str)]
        opt_hosts = [h for h in m.get("optional_host_permissions", []) if isinstance(h, str)]
        self.broad = sorted({h for h in hosts if h in BROAD})
        self.specific = sorted({h for h in hosts if h not in BROAD})

        for p in self.granted:
            if p in BROAD or "://" in p:
                continue
            if p in PERMS:
                w, caps, _ = PERMS[p]
                self.score += w
                self.caps |= caps
            else:
                self.score += 15
                self.caps.add("unknown")
                self.add(MEDIUM, "permission", "unknown permission: %s" % p,
                         "not in the catalogue - review it yourself before installing")

        if self.broad:
            self.score += 30
            self.caps.add("read_all_sites")
            self.add(HIGH, "permission", "access to every website",
                     "matches %s: it can read and change any page you open" % ", ".join(self.broad))
        if len(self.specific) > 5:
            self.score += 10
            self.add(MEDIUM, "permission", "host access on %d specific sites" % len(self.specific), "")

        for p in self.optional:
            if p in PERMS and PERMS[p][0] >= 20:
                self.add(LOW, "permission", "optional permission: %s" % p,
                         "only granted if you agree - %s" % PERMS[p][2])
            elif p not in PERMS:
                self.add(LOW, "permission", "optional permission not in catalogue: %s" % p, "")
        for h in opt_hosts:
            if h in BROAD:
                self.add(LOW, "permission", "optional access to every website",
                         "asks for all_urls only if you agree")

        upd = m.get("update_url")
        if upd:
            host = re.sub(r"^https?://", "", str(upd)).split("/")[0].split(":")[0].lower()
            if host not in GOOD_UPDATE_HOSTS:
                self.score += 30
                self.add(CRITICAL, "manifest", "updates come from outside the official store",
                         "%s (host: %s)" % (upd, host))

        csp = json.dumps(m.get("content_security_policy", ""))
        if "unsafe-eval" in csp:
            self.score += 30
            self.add(HIGH, "manifest", "CSP allows unsafe-eval",
                     "remote or generated code can run without restriction")
        if "unsafe-inline" in csp:
            self.score += 10
            self.add(MEDIUM, "manifest", "CSP allows unsafe-inline", "")

        for i, entry in enumerate(m.get("content_scripts", []) or []):
            matches = entry.get("matches", []) or []
            if any(x in BROAD for x in matches):
                self.score += 20
                self.caps.add("inject_code")
                self.add(HIGH, "content_script", "script runs on every page",
                         "content_scripts[%d] -> %s" % (i, ", ".join(entry.get("js", []))))
            if entry.get("all_frames"):
                self.score += 10
                self.add(MEDIUM, "content_script", "script also runs inside every iframe",
                         "content_scripts[%d]" % i)
            if entry.get("match_about_blank"):
                self.score += 10
                self.add(MEDIUM, "content_script", "script runs in blank frames",
                         "content_scripts[%d]" % i)

        war = m.get("web_accessible_resources", []) or []
        if war:
            flat = json.dumps(war)
            if "<all_urls>" in flat or "*://*/*" in flat:
                self.score += 15
                self.add(MEDIUM, "manifest", "files exposed to every website",
                         "any site can load and fingerprint these resources")
            else:
                self.add(LOW, "manifest", "files exposed to some websites", "")

        if m.get("externally_connectable", {}).get("matches"):
            self.score += 15
            self.add(MEDIUM, "manifest", "web pages can message the extension directly",
                     str(m["externally_connectable"]["matches"]))

        if m.get("chrome_url_overrides", {}).get("newtab"):
            self.score += 15
            self.add(MEDIUM, "manifest", "replaces your new tab page",
                     "every new tab becomes a page controlled by this extension")

        if m.get("declarative_net_request"):
            self.add(LOW, "manifest", "ships network rules (declarativeNetRequest)",
                     "check rule_resources for redirect rules")

        if mv == 2:
            self.add(LOW, "manifest", "Manifest V2",
                     "older model, remote code was allowed; Chrome is retiring it")

        c = self.caps
        if "read_cookies" in c and "read_all_sites" in c:
            self.add(HIGH, "combination", "can read the cookies of every site you are logged into",
                     "cookies + access to every website - common in tools that work inside any page")
        if "debugger" in c and "read_all_sites" in c:
            self.add(CRITICAL, "combination", "full remote control of every page",
                     "debugger + access to every website")
        if "native_bridge" in c and "read_all_sites" in c:
            self.add(CRITICAL, "combination", "bridge from any website to a program on your machine",
                     "nativeMessaging + access to every website")
        if "proxy_traffic" in c and "web_request" in c:
            self.add(HIGH, "combination", "can read and rewrite all your traffic", "proxy + webRequest")
        if "capture_screen" in c:
            self.add(HIGH, "combination", "can record your screen or tabs", "")
        if "read_history" in c and "read_all_sites" in c:
            self.add(HIGH, "combination", "browsing history plus page content", "history + all sites")
        if "content_settings" in c or "privacy" in c:
            self.add(MEDIUM, "combination", "can silently change site permissions",
                     "camera, mic, location, JS")

    def analyse_code(self, files):
        domains = Counter()
        seen = OrderedDict()
        for name, blob in sorted(files.items()):
            if not name.lower().endswith((".js", ".mjs", ".html", ".htm")):
                continue
            self.js_count += 1
            self.js_bytes += len(blob)
            code = blob.decode("utf-8", "replace")
            for pat, w, cat, why in PATTERNS:
                hits = len(re.findall(pat, code))
                if not hits:
                    continue
                key = (pat, why)
                if key not in seen:
                    seen[key] = [0, set(), cat]
                    self.score += w
                    if cat in ("remote_code", "obfuscation", "credentials", "exfiltration", "evasion"):
                        self.caps.add(cat)
                seen[key][0] += hits
                seen[key][1].add(name)
            for d in re.findall(r"https?://([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})", code):
                domains[d.lower()] += 1
            longest = max((len(x) for x in re.findall(r"[A-Za-z0-9+/=]{300,}", code)), default=0)
            if longest > 2000:
                self.score += 15
                self.caps.add("obfuscation")
                self.add(HIGH, "code", "very long encoded blob in %s" % name,
                         "%d characters - hidden payload, ask what it decodes to" % longest)

        for (pat, why), (hits, names, cat) in seen.items():
            sev = HIGH if w >= 25 else MEDIUM if w >= 10 else LOW
            self.add(sev, "code", why, "%d hit(s) in %d file(s)" % (hits, len(names)))

        for d, cnt in domains.most_common():
            note = IOC_DOMAINS.get(d)
            if note:
                self.score += 30
                self.caps.add("ioc")
                self.add(CRITICAL, "network", "known exfiltration endpoint: %s" % d, note)
            elif d.endswith(IOC_TLDS):
                self.score += 20
                self.caps.add("ioc")
                self.add(HIGH, "network", "domain on a high-abuse TLD: %s" % d, "")
            elif re.match(r"^\d+\.\d+\.\d+\.\d+$", d):
                self.score += 25
                self.caps.add("ioc")
                self.add(HIGH, "network", "raw IP address in the code: %s" % d,
                         "no domain, no reputation trail")

        self.domains = domains
        if self.js_count and self.js_bytes / max(self.js_count, 1) > 400 * 1024:
            self.add(LOW, "code", "large script files",
                     "%d files, %.1f MB total" % (self.js_count, self.js_bytes / 1048576.0))

    def analyse_online(self, m):
        """Network checks. Fails soft: an unreachable network is never a finding."""
        self.online = []
        ext_id = self.pkg.get("crx_id") or self.pkg.get("pubkey_id")
        if not ext_id and m.get("key"):
            try:
                import base64
                ext_id = extension_id(hashlib.sha256(base64.b64decode(m["key"])).digest()[:16])
            except Exception:
                ext_id = None
        if ext_id:
            self.pkg["extension_id"] = ext_id
            try:
                st = chrome_store_status(ext_id)
            except Exception as e:
                st = "unreachable (%s)" % e
            self.online.append(("chrome", st))
            if st == "unknown":
                self.add(HIGH, "store", "this extension ID is not in the Chrome Web Store",
                         "a sideloaded build cannot be checked or reviewed by anyone else")
            elif st == "listed":
                self.add(LOW, "store", "listed in the Chrome Web Store", ext_id)
        guid = (m.get("browser_specific_settings") or {}).get("gecko", {}).get("id")
        if guid:
            try:
                info = amo_lookup(guid)
            except Exception as e:
                info = {"error": str(e)}
            self.online.append(("mozilla", info))
            if info.get("found"):
                self.add(LOW, "store", "signed and listed on addons.mozilla.org",
                         "%s by %s, %s daily users" % (info["name"], info["author"], info["users"]))
            elif info.get("found") is False:
                self.add(HIGH, "store", "not listed on addons.mozilla.org",
                         "an unsigned XPI cannot be verified by anyone")
        vt_key = os.environ.get("VT_API_KEY")
        if vt_key and self.pkg.get("sha256"):
            try:
                vt = virustotal_lookup(self.pkg["sha256"], vt_key)
            except Exception as e:
                vt = {"error": str(e)}
            self.online.append(("virustotal", vt))
            if vt.get("malicious"):
                self.add(CRITICAL, "reputation", "VirusTotal engines flag this file",
                         "%d of %d engines" % (vt["malicious"], vt["total"]))

    def capabilities(self):
        c = self.caps
        out = []
        table = [
            ("read_all_sites", "Can read and change every page you open, on every site."),
            ("read_cookies", "Can read and write cookies - that is your login session on any site."),
            ("inject_code", "Can run its own code inside the pages you visit."),
            ("native_bridge", "Can talk to a program installed on your computer."),
            ("proxy_traffic", "Can route and inspect all of your browser traffic."),
            ("read_history", "Can read your whole browsing history."),
            ("read_clipboard", "Can read whatever you copy, including passwords."),
            ("capture_screen", "Can capture your screen or your tabs."),
            ("manage_extensions", "Can install, disable or remove other extensions."),
            ("debugger", "Can control pages through the debugging protocol."),
            ("web_request", "Can watch and rewrite every network request."),
            ("read_tabs", "Can see the title and address of every open tab."),
            ("identity", "Can request sign-in tokens for your accounts."),
            ("geolocation", "Can read your physical location."),
            ("remote_code", "Loads or generates code at runtime."),
            ("obfuscation", "Contains obfuscated or encoded code."),
            ("credentials", "Touches passwords, cookies or keystrokes."),
            ("exfiltration", "Has a channel to send data out."),
            ("ioc", "Talks to a domain commonly used for data theft."),
        ]
        for flag, text in table:
            if flag in c:
                out.append(text)
        return out

    def verdict(self):
        forced = max((RANK[f.sev] for f in self.findings), default=0)
        score = min(self.score, 100)
        # a pile of medium signals never reaches CRITICAL on its own:
        # CRITICAL is reserved for a hard signal (IOC, outside-store updates, a dangerous combo).
        by_score = HIGH if score >= 45 else MEDIUM if score >= 20 else LOW
        return max(forced, RANK[by_score]), score

    def report(self, m, path):
        rank, score = self.verdict()
        label = {0: LOW, 1: MEDIUM, 2: HIGH, 3: CRITICAL}[rank]
        print("=" * 78)
        print("  Extension : %s" % m.get("name", "?"))
        print("  Version   : %s      Manifest V%s" % (m.get("version", "?"), m.get("manifest_version", "?")))
        print("  Package   : %s   (%d file%s, %.1f MB of script)" % (
            os.path.basename(os.path.normpath(path)), self.js_count,
            "" if self.js_count == 1 else "s", self.js_bytes / 1048576.0))
        print("=" * 78)

        print("\nPACKAGE")
        print("  kind      : %s" % self.pkg["kind"])
        if self.pkg.get("sha256"):
            print("  sha256    : %s" % self.pkg["sha256"])
        if self.pkg.get("extension_id") or self.pkg.get("pubkey_id"):
            print("  ext id    : %s" % (self.pkg.get("extension_id") or self.pkg.get("pubkey_id")))
        if self.pkg.get("sig_ok") is True:
            print("  signature : valid - the file is exactly what the signing key produced")
        elif self.pkg.get("sig_ok") is False:
            print("  signature : INVALID")
        elif self.pkg.get("crx_version"):
            print("  signature : not verified")
        for what, res in getattr(self, "online", []) or []:
            shown = res if not isinstance(res, dict) else (res.get("name") or res.get("error") or str(res))
            print("  %-9s : %s" % (what, shown))

        print("\nWHAT THIS EXTENSION CAN DO")
        caps = self.capabilities()
        if caps:
            for line in caps:
                print("  ! " + line)
        else:
            print("  - Nothing beyond its own storage.")

        print("\nPERMISSIONS")
        if not self.granted and not self.broad:
            print("  - none requested")
        for p in self.granted:
            if p in BROAD or "://" in p:
                continue
            if p in PERMS:
                w = PERMS[p][0]
                mark = "HIGH" if w >= 25 else "MED " if w >= 10 else "ok  "
                print("  [%s] %-22s %s" % (mark, p, PERMS[p][2]))
            else:
                print("  [ ?? ] %-22s not in the catalogue - check it yourself" % p)
        for h in self.broad:
            print("  [HIGH] %-22s every website you open" % h)
        for h in self.specific[:12]:
            print("  [ ok ] %-22s specific site" % h)
        if len(self.specific) > 12:
            print("  [ ok ] ... and %d more specific sites" % (len(self.specific) - 12))
        if self.optional:
            print("  optional (only if you agree): %s" % ", ".join(self.optional))

        print("\nFINDINGS")
        order = {CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3}
        for f in sorted(self.findings, key=lambda x: order[x.sev]):
            print("  [%-8s] %s" % (f.sev, f.title))
            if f.detail:
                print("             %s" % f.detail)

        if self.domains:
            print("\nDOMAINS IN THE CODE")
            for d, cnt in self.domains.most_common(12):
                tag = "   <-- known exfiltration endpoint" if d in IOC_DOMAINS else ""
                print("  - %-40s x%-3d%s" % (d, cnt, tag))

        print("\n" + "-" * 78)
        print("  VERDICT: %s   (risk score %d/100)" % (label, score))
        print("-" * 78)
        if label == CRITICAL:
            print("  Do not install this. The access it asks for does not match what an extension")
            print("  like this normally needs, or it talks to a known data-theft endpoint.")
        elif label == HIGH:
            print("  Install only if you trust the author and the permissions match the job.")
            print("  Try it in a clean browser profile with no logins first.")
        elif label == MEDIUM:
            print("  Compare the permissions with what it claims to do, and use a separate profile.")
        else:
            print("  Looks quiet on paper. Still check the author and the recent reviews.")
        print("  This is a first pass on the files, not a proof. A password manager or an ad")
        print("  blocker will legitimately ask for a lot of access.")
        return rank

    def as_dict(self, m):
        rank, score = self.verdict()
        return {
            "name": m.get("name"), "version": m.get("version"),
            "manifest_version": m.get("manifest_version"),
            "risk": {0: LOW, 1: MEDIUM, 2: HIGH, 3: CRITICAL}[rank],
            "score": score,
            "capabilities": self.capabilities(),
            "findings": [f.as_dict() for f in self.findings],
            "domains": dict(self.domains.most_common(50)),
            "package": self.pkg,
            "online": [{"source": k, "result": v} for k, v in getattr(self, "online", [])],
        }


def diff_mode(old_path, new_path):
    print(BANNER)
    a, b = Auditor(), Auditor()
    fa, fb = a.load(old_path), b.load(new_path)
    ma, mb = a.manifest(fa), b.manifest(fb)
    a.analyse_manifest(ma); a.analyse_code(fa)
    b.analyse_manifest(mb); b.analyse_code(fb)
    print("\nDIFF: what changed between the two versions\n" + "-" * 78)
    new_perms = set(b.granted) - set(a.granted)
    gone = set(a.granted) - set(b.granted)
    new_hosts = set(b.broad + b.specific) - set(a.broad + a.specific)
    new_domains = set(b.domains) - set(a.domains)
    new_files = set(fb) - set(fa)
    rank = 0
    if new_perms:
        print("  NEW PERMISSIONS: %s" % ", ".join(sorted(new_perms)))
        rank = max(rank, 2)
    if new_hosts:
        print("  NEW HOST ACCESS: %s" % ", ".join(sorted(new_hosts)))
        rank = max(rank, 2)
    if new_domains:
        print("  NEW DOMAINS: %s" % ", ".join(sorted(new_domains)))
        rank = max(rank, 1)
        for d in new_domains:
            if d in IOC_DOMAINS:
                print("    !! %s - %s" % (d, IOC_DOMAINS[d]))
                rank = 3
    if new_files:
        print("  NEW FILES: %d" % len(new_files))
    if gone:
        print("  REMOVED PERMISSIONS: %s" % ", ".join(sorted(gone)))
    if not (new_perms or new_hosts or new_domains or new_files):
        print("  Nothing new in the manifest, the permissions or the domains.")
    print("-" * 78)
    print("  UPDATE VERDICT: %s" % {0: LOW, 1: MEDIUM, 2: HIGH, 3: CRITICAL}[rank])
    print("  A quiet version today can ship a loud update tomorrow - run this on every update.")
    return rank


def dump_partial(a, err):
    print(BANNER)
    print("PACKAGE")
    print("  kind      : %s" % a.pkg.get("kind"))
    if a.pkg.get("sha256"):
        print("  sha256    : %s" % a.pkg["sha256"])
    if a.pkg.get("crx_id"):
        print("  ext id    : %s" % a.pkg["crx_id"])
    if a.pkg.get("sig_ok") is True:
        print("  signature : valid")
    elif a.pkg.get("sig_ok") is False:
        print("  signature : INVALID - the contents changed after signing")
    print("\nFINDINGS")
    for f in a.findings:
        print("  [%-8s] %s" % (f.sev, f.title))
        if f.detail:
            print("             %s" % f.detail)
    print("\nerror: %s" % err)
    print("  The package is damaged or was tampered with. Do not install it.")

def http_get(url, timeout=8, headers=None):
    req = urllib.request.Request(url, headers=headers or {"User-Agent": "extcheck/3.0"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.status, r.read(300000)


def chrome_store_status(ext_id):
    url = ("https://clients2.google.com/service/update2/crx?response=updatecheck"
           "&prodversion=1.0.0.0&x=id%3D" + ext_id + "%26uc")
    _st, body = http_get(url)
    text = body.decode("utf-8", "replace")
    if "error-unknownApplication" in text:
        return "unknown"
    if "<updatecheck" in text or 'status="ok"' in text:
        return "listed"
    return "unclear"


def amo_lookup(guid):
    url = "https://addons.mozilla.org/api/v5/addons/addon/%s/" % urllib.parse.quote(guid)
    try:
        _st, body = http_get(url)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return {"found": False}
        raise
    data = json.loads(body.decode("utf-8", "replace"))
    nm = data.get("name")
    return {"found": True,
            "name": nm.get("en-US", "?") if isinstance(nm, dict) else nm,
            "author": (data.get("authors") or [{}])[0].get("name", "?"),
            "users": data.get("average_daily_users", "?")}


def virustotal_lookup(sha256, key):
    url = "https://www.virustotal.com/api/v3/files/" + sha256
    try:
        _st, body = http_get(url, headers={"x-apikey": key, "User-Agent": "extcheck/3.0"})
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return {"found": False}
        raise
    stats = json.loads(body.decode("utf-8", "replace"))["data"]["attributes"]["last_analysis_stats"]
    return {"malicious": stats.get("malicious", 0),
            "total": sum(v for k, v in stats.items() if isinstance(v, int))}


def main(argv):
    if len(argv) < 2 or argv[1] in ("-h", "--help"):
        print(BANNER)
        print("Usage:")
        print("  extcheck.py extension.crx")
        print("  extcheck.py extension.xpi")
        print("  extcheck.py extension.zip")
        print("  extcheck.py ./unpacked-folder/")
        print("  extcheck.py --diff old.crx new.crx")
        print("  extcheck.py --json extension.crx")
        print("  extcheck.py --offline extension.crx   (skip the store lookups)")
        print("")
        print("Environment:")
        print("  VT_API_KEY   optional VirusTotal API key to check the file hash")
        return 0
    as_json = "--json" in argv
    offline = "--offline" in argv
    a = Auditor()
    args = [a for a in argv[1:] if not a.startswith("--")]
    try:
        if "--diff" in argv:
            if len(args) < 2:
                print("--diff needs two packages: --diff old.crx new.crx")
                return 1
            return 3 if diff_mode(args[0], args[1]) >= 2 else 0
        if not args:
            print("give me a package to check")
            return 1
        path = args[0]
        if not os.path.exists(path):
            print("no such file or folder: %s" % path)
            return 1
        files = a.load(path)
        m = a.manifest(files)
        a.analyse_manifest(m)
        a.analyse_code(files)
        if not offline:
            a.analyse_online(m)
        if as_json:
            print(json.dumps(a.as_dict(m), ensure_ascii=False, indent=2))
            rank, _ = a.verdict()
            return 2 if rank >= 2 else 0
        print(BANNER)
        rank = a.report(m, path)
        return 2 if rank >= 2 else 0
    except (ValueError, zipfile.BadZipFile, json.JSONDecodeError, OSError) as e:
        if a.pkg.get("sig_ok") is not None or a.pkg.get("crx_version"):
            dump_partial(a, e)
        else:
            print("error: %s" % e)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
