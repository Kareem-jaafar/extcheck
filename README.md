# extcheck

Static pre-install auditor for browser extensions. It reads the package before you install it: permissions, dangerous combinations, code patterns, the CRX3 signature and the store listing. Nothing is executed.

## Install

```bash
git clone https://github.com/Kareem-jaafar/extcheck.git && cd extcheck
python3 extcheck.py --help
```

Or the single file, no dependencies:

```bash
curl -O https://raw.githubusercontent.com/Kareem-jaafar/extcheck/main/extcheck.py
```

## Use

```bash
python3 extcheck.py extension.crx          # or .xpi, .zip, unpacked folder
python3 extcheck.py --diff old.crx new.crx # what changed between two versions
python3 extcheck.py --json extension.crx   # machine-readable
python3 extcheck.py --offline extension.crx
```

Exit codes: `0` clean, `1` unreadable file, `2` HIGH or CRITICAL, `3` dangerous update.

## Getting an extension to test

**Firefox**

```bash
curl -L -o ublock.xpi https://addons.mozilla.org/firefox/downloads/latest/ublock-origin/latest.xpi
python3 extcheck.py ublock.xpi
```

The slug is the last part of the addon page address.

**Chrome and Edge** have no download button. Install the extension in a throwaway profile, then point extcheck at the copy the browser saved:

- Linux: `~/.config/google-chrome/Default/Extensions/<id>/<version>/`
- macOS: `~/Library/Application Support/Google/Chrome/Default/Extensions/<id>/<version>/`
- Windows: `%LOCALAPPDATA%\Google\Chrome\User Data\Default\Extensions\<id>\<version>\`

The ID is the 32-character string in the store address.

## What it reports

- What the extension can do, in plain sentences before any number
- Every permission, optional ones kept separate, unknown ones flagged
- Dangerous combinations: `cookies`+`<all_urls>`, `debugger`+`<all_urls>`, `nativeMessaging`+`<all_urls>`, `proxy`+`webRequest`
- Code: eval and remote code, obfuscation, password and cookie access, sendBeacon, debugger API
- Known exfiltration domains: Telegram bot API, webhooks, ngrok, paste sites, raw IPs
- CRX3 signature, and the extension ID derived from the signing key
- Whether the ID exists in the Chrome Web Store, or the addon record on AMO
- Optional VirusTotal on the package hash, with `VT_API_KEY`

## Verdicts

| Verdict | Meaning |
|---|---|
| CRITICAL | Do not install. Hard signal only: bad signature, ID mismatch, updates from outside the store, exfiltration endpoint, dangerous combination |
| HIGH | Trust the author, and check the permissions match the job |
| MEDIUM | Compare the permissions with what it claims to do |
| LOW | Quiet on paper |

A pile of medium signals never reaches CRITICAL on its own, so an ad blocker or a password manager is not told "do not install".

## Demo

```bash
python3 extcheck.py demo/benign
python3 extcheck.py demo/malicious
python3 extcheck.py --diff demo/updates/v1 demo/updates/v2
```

## Screenshots

![malicious extension](screenshots/screenshot-3-malicious.png)

![diff between two versions](screenshots/screenshot-4-diff.png)

## Limits

It does not run the extension, does not deobfuscate deeply, and cannot prove an extension is safe. A HIGH verdict means read the code.

## Author

Kareem Jaafar. MIT licence.
