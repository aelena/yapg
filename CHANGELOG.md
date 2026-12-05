# Changelog

## 0.4.1 — 2026-12-05

- Web page is an installable PWA: manifest, icons, and a service worker that caches the page's files so it opens offline. The Pages workflow stamps the worker with the commit so installed copies update on each deploy.
- Web: an ⓘ About button opens a dialog with a QR code for https://aelena.com/yapg/ (a static SVG from `scripts/make_qr.py`, so the page still needs no network and no QR library).
- Web: install prompt. On iPhone/iPad a dismissible banner says Share > Add to Home Screen (iOS has no install API); Chromium browsers get a real Install button. Hidden once installed. Apple standalone meta tags.
- Fix: `recovery --groups N` now always gives exactly N chunks (6 chars in 4 groups used to come out as 3, and 9 as 3). Same fix on the web page.
- Fix: `totp code` failed with "Incorrect padding" on secrets written with spaces (`JBSW Y3DP ...`).
- Fix: `check` did not recognise a Spanish passphrase that used one of the list's capitalised words, so it overstated the bits.
- Web: an error no longer leaves the previous batch downloadable or the old strength reading on screen; the passphrase separator may be empty, as in the CLI; the Presets tab shows the real `keygen preset NAME` command.

## 0.4.0 — 2026-11-04

- Distribution renamed to `yapg-py` for PyPI (`yapg` there is an unrelated project). The import package is still `keygen`; the commands are still `keygen` and `yapg`.
- Web page: `Pronounceable` and `Presets` tabs, so every generator the CLI offers (bar the key-material ones) is on the page too.
- Release workflow with PyPI trusted publishing, triggered by a `vX.Y.Z` tag.

## 0.3.0 — 2026-11-03

- `check`: entropy estimate, passphrase detection, keyboard/repeat/sequence penalties, optional Have I Been Pwned lookup (k-anonymity).
- `totp new` and `totp code` (RFC 6238), otpauth URI, optional ASCII QR.
- `ssh`, `wireguard`, `jwt-secret`, `htpasswd` (bcrypt, `$2y$`).
- `preset`: twelve built-ins plus a TOML file of your own.
- Spanish and German Diceware wordlists with their licences; `pronounceable`.
- `selftest`: chi-squared uniformity check per alphabet, run in CI.
- CI on ubuntu and windows, GitHub Pages deploy of `web/`, UTF-8 output on Windows.

## 0.2.0 — 2026-11-03

- Packaged as `keygen` with a Typer CLI; Sanic API moved into the package.
- Passphrases, PINs, grouped recovery codes, entropy helpers, prefix validation.
- Web page: passphrase and PIN tabs, entropy meter, inline errors.
