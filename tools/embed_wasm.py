from base64 import b64decode
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
START = "<!-- WASM_BASE64_START -->"
END = "<!-- WASM_BASE64_END -->"

html_path = ROOT / "index.html"
binary_path = ROOT / "engine.wasm"
base64_path = ROOT / "engine.b64"

html = html_path.read_text(encoding="utf-8")
encoded = base64_path.read_text(encoding="ascii").strip()
if b64decode(encoded, validate=True) != binary_path.read_bytes():
    raise SystemExit("engine.b64 does not match engine.wasm")
if html.count(START) != 1 or html.count(END) != 1:
    raise SystemExit("index.html must contain one pair of WASM markers")

begin = html.index(START) + len(START)
finish = html.index(END)
if finish < begin:
    raise SystemExit("WASM markers are out of order")
html = html[:begin] + f'\n  <script id="wasm-b64" type="application/octet-stream">{encoded}</script>\n  ' + html[finish:]
html_path.write_text(html, encoding="utf-8")
