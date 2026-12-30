"""Rebuild static hosting files from the generated standalone course."""
from pathlib import Path
import hashlib
import re

root = Path(__file__).resolve().parent
pub = root / "public"
html = (root / "src/SOC_Sentinel_45_Day_Console.html").read_text(encoding="utf-8")
meta = """<meta name="apple-mobile-web-app-title" content="SOC Sentinel">
<link rel="apple-touch-icon" href="./icon-180.png">
<link rel="manifest" href="./manifest.json">
<link rel="icon" href="./icon-192.png" type="image/png">
"""
register = """<script>
(function () {
  if (typeof navigator !== 'undefined' && 'serviceWorker' in navigator && location.protocol === 'https:') {
    navigator.serviceWorker.register('./sw.js').catch(function () {
      // Online console remains available if this browser cannot cache it.
    });
  }
}());
</script>
"""
assert html.count("<head>") == 1 and html.count("</body>") == 1
html = html.replace("<head>", "<head>\n" + meta + "\n", 1).replace("</body>", register + "</body>", 1)
(pub / "index.html").write_text(html, encoding="utf-8")
sw = (pub / "sw.js").read_text(encoding="utf-8")
version = hashlib.sha256(html.encode()).hexdigest()[:12]
sw, count = re.subn(r"var CACHE = 'soc-sentinel-app-[^']+';", "var CACHE = 'soc-sentinel-app-" + version + "';", sw, count=1)
assert count == 1
(pub / "sw.js").write_text(sw, encoding="utf-8")
print("Static console built.")
