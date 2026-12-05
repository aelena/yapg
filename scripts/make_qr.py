"""Render web/icons/qr-yapg.svg, the About dialog's QR code. Needs the [qr] extra.

    python scripts/make_qr.py [URL]
"""

import sys
from pathlib import Path

import qrcode

URL = sys.argv[1] if len(sys.argv) > 1 else "https://aelena.com/yapg/"
OUT = Path(__file__).resolve().parents[1] / "web" / "icons" / "qr-yapg.svg"

qr = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_M, border=2)
qr.add_data(URL)
qr.make(fit=True)
m = qr.get_matrix()
n = len(m)
# One path of dark modules on white: small, sharp at any size, no script needed.
d = "".join(f"M{x} {y}h1v1h-1z" for y, row in enumerate(m) for x, v in enumerate(row) if v)
svg = (
    f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {n} {n}" shape-rendering="crispEdges">'
    f"<title>QR code for {URL}</title>"
    f'<rect width="{n}" height="{n}" fill="#fff"/><path d="{d}" fill="#0f1115"/></svg>\n'
)
OUT.write_bytes(svg.encode("utf-8"))
print(f"wrote {OUT} ({n}x{n} modules)")
