# extcheck

**A static pre-install auditor for browser extensions.**

You are about to install an extension. It asks for permissions, ships a few thousand lines of JavaScript, and gets automatic updates forever after. `extcheck` reads the package before you install it and tells you what it can actually do, whether the file is signed, and whether the store knows about it.

Nothing is installed, nothing is executed, and no code from the package is ever run.

```
+------------------------------------------------------+
|  extcheck  3.0    offline browser extension auditor  |
|  created by Kareem Jaafar                            |
+------------------------------------------------------+
```

---

## Why

Extensions are the quietest way to lose an account. A "photo saver" that asks for `cookies` and access to every site can read your session cookie for your bank, your mail and your cloud, and send it anywhere. It does not need a single exploit. It just needs you to click **Add to Chrome**.

The question is never "does this extension have dangerous permissions". Almost every useful extension does. The question is:

> Does the access it asks for match what it claims to do?

`extcheck` answers that in under a second.

---

## Quick start

```bash
python3 extcheck.py extension.crx
python3 extcheck.py extension.xpi
python3 extcheck.py extension.zip
python3 extcheck.py ./unpacked-folder/
```

No dependencies. Python 3.8+, standard library only.

### Compare two versions

```bash
python3 extcheck.py --diff PhotoSaver-1.0.crx PhotoSaver-2.0.crx
```

This is the most important command. A clean extension today can ship a hostile update tomorrow, and the browser will install it for you silently. Run the diff on every update.

### Other flags

| Flag | What it does |
|---|---|
| `--diff A B` | Show what changed between two versions: new permissions, new hosts, new domains |
| `--json` | Machine-readable output, for a pipeline or a CI check |
| `--offline` | Skip the store lookups and stay fully local |

Environment: `VT_API_KEY` adds an optional VirusTotal check on the package hash.

Exit codes: `0` clean, `1` the file could not be read, `2` HIGH or CRITICAL, `3` a dangerous update in `--diff` mode.

---

## Screenshots

**A quiet extension**

![clean](screenshots/screenshot-2-clean.png)

**A hostile one**

![malicious](screenshots/screenshot-3-malicious.png)

**The update that should stop you**

![diff](screenshots/screenshot-4-diff.png)

**Usage**

![usage](screenshots/screenshot-1-usage.png)

---

## What it checks

### 1. What the extension can actually do

Before any number, the report lists capabilities in plain language:

- Can read and change every page you open, on every site
- Can read and write cookies, that is your login session on any site
- Can run its own code inside the pages you visit
- Can talk to a program installed on your computer
- Can route and inspect all of your browser traffic
- Can record your screen or your tabs

A number alone tells you nothing. A sentence tells you whether to care.

### 2. The manifest

- Every permission, weighted, with `optional_permissions` kept separate from granted ones
- Unknown permissions are flagged, not ignored. An unrecognised permission is a reason to look, not a reason to relax
- Broad host access (`<all_urls>`, `*://*/*`) and the number of specific hosts
- `content_scripts` that run on every page, inside every iframe, or in blank frames
- `web_accessible_resources` exposed to the web
- `externally_connectable` - pages that can message the extension directly
- `chrome_url_overrides` - a new tab page the extension controls
- `content_security_policy` with `unsafe-eval` or `unsafe-inline`
- `update_url` parsed to its real host, never substring-matched

### 3. Dangerous combinations

Some permission pairs are worse than the sum of their parts. These are evaluated as combinations and override the score:

| Combination | Meaning |
|---|---|
| `cookies` + `<all_urls>` | Can steal the session of any site you are logged into |
| `debugger` + `<all_urls>` | Full remote control of every page |
| `nativeMessaging` + `<all_urls>` | A bridge from any website to a program on your machine |
| `proxy` + `webRequest` | Can read and rewrite all of your traffic |
| `history` + `<all_urls>` | Browsing history plus page content |

### 4. The code

Static pattern matching across every JS and HTML file, deduplicated across files:

- Remote code: `eval`, `new Function`, remote `importScripts`, dynamic `import()`, `<script src="http...">`, `fetch(...).then(eval)`
- Obfuscation: `_0x...` hex arrays, `atob`, `String.fromCharCode`, multi-kilobyte encoded blobs
- Credential access: cookies API, `document.cookie`, password field selectors, keystroke and submit listeners
- Exfiltration: `sendBeacon`, WebSocket
- Evasion: debugger API, native messaging, `onMessageExternal`, extension management

### 5. Network indicators

Domains are extracted from the code and checked against a list of endpoints that show up in real extension malware: Telegram bot API, throwaway webhooks, ngrok tunnels, Cloudflare Workers, paste sites, Discord webhooks, out-of-band testing collectors, URL shorteners, high-abuse TLDs, and raw IP addresses.

### 6. The package signature

For `.crx` files the CRX3 header is parsed and the RSA signature is verified in pure Python:

- Is the signature valid for these exact bytes?
- Does the extension ID declared in the header match the ID derived from the signing key?
- Is the file a plain zip with no signature at all?

If one byte changed after signing, the verdict is CRITICAL. A plain zip or an unpacked folder has no signature to check, and the report says so.

### 7. The store

- **Chrome:** asks the Web Store whether the extension ID exists. An ID the store does not know is a sideloaded build that nobody reviewed
- **Firefox:** asks addons.mozilla.org for the addon record and reports the author and the daily user count
- **VirusTotal:** optional, on the package SHA-256

---

## How the verdict works

| Verdict | Meaning |
|---|---|
| **CRITICAL** | Do not install. Only produced by a hard signal: an invalid signature, an ID that does not match its key, updates from outside the store, a known exfiltration endpoint, or one of the dangerous combinations above |
| **HIGH** | Install only if you trust the author and the permissions match the job. Use a clean profile with no logins |
| **MEDIUM** | Compare the permissions with what it claims to do |
| **LOW** | Quiet on paper. Still check the author and the reviews |

The score is capped at 100, and **a pile of medium signals can never reach CRITICAL on its own**. That rule exists because of a mistake I made in v2: an ad blocker scored 65 and the tool told me not to install it. A blocker legitimately needs `declarativeNetRequest`, `webRequest` and access to every site. If a tool cries wolf on uBlock Origin, you stop reading its output.

---

## Demo

`demo/` contains three packages you can run it against right now:

```bash
python3 extcheck.py demo/benign        # a quiet tab manager
python3 extcheck.py demo/malicious     # a cookie stealer
python3 extcheck.py --diff demo/updates/v1 demo/updates/v2
```

The third one is the whole point: version 1.0 only saves photos, version 2.0 adds `cookies`, `history`, `<all_urls>` and a Telegram endpoint.

---

## Speed

Measured on a single CPU core:

| Package | Time |
|---|---|
| Small extension (ad blocker) | 0.06 s |
| 7.8 MB, 120 JS files | 0.56 s |
| 10.7 MB | 0.71 s |
| Signed CRX with signature check | 0.05 s |
| Same CRX plus the store lookup | 0.16 s |

Roughly 10 MB per second. The only variable part is the network call, and `--offline` removes it.

---

## What it does not do

- It does not run the extension, so it cannot see behaviour that only appears at runtime
- It does not deobfuscate deeply. A determined packer will get past pattern matching
- It cannot tell you that an extension is safe. It tells you what to look at
- A password manager or an ad blocker will legitimately score HIGH. Read the capabilities, not the number

Treat the output as a first pass that saves you from the obvious ones, and read the code when the verdict is HIGH or CRITICAL.

---

## Author

**Kareem Jaafar** - cybersecurity student, penetration testing.

If this saved you from one bad extension, star the repo.

## License

MIT
