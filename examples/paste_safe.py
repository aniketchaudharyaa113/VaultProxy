"""Paste-safe: hide secrets before you paste into any AI chat. Runs only on your computer.

    pip install vaultproxy                # text and text files
    pip install "vaultproxy[vision,pdf]"  # also images and PDFs (Python 3.11-3.12)
    python examples/paste_safe.py         # then open http://127.0.0.1:8765
"""
import asyncio
import base64
import importlib.util
import json
import select
import shutil
from http.server import BaseHTTPRequestHandler, HTTPServer

from vaultproxy import mask, restore
from vaultproxy.vault import RequestVault

PORT, MAX_BODY = 8765, 14_000_000
vault = RequestVault()  # in memory only; "Forget" or closing the app clears it

PAGE = """<!doctype html><meta charset="utf-8"><title>Paste Safe</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>:root{color-scheme:light dark}body{font:16px system-ui;max-width:760px;margin:auto;padding:16px}
textarea{width:100%;box-sizing:border-box;height:130px;font:14px monospace}button{padding:8px 14px;margin:6px 6px 6px 0}
img{max-width:100%;border:1px solid #888}.w{border-left:4px solid #d29922;padding:4px 10px}</style>
<h1>Paste Safe</h1>
<p class="w">Runs on your computer. It does <b>not</b> catch names or addresses, and can miss other things.
Read the result before you send it.</p>
<h2>1. Hide</h2>
<textarea id="t" placeholder="Paste your text here"></textarea>
<p>or a file (text, image, PDF): <input type="file" id="f"></p>
<button id="hide">Hide secrets</button><button id="forget">Forget everything</button>
<p id="msg" role="status"></p>
<textarea id="out" readonly placeholder="Safe text appears here"></textarea>
<button id="copy">Copy safe text</button><div id="imgs"></div>
<h2>2. Put them back</h2>
<textarea id="r" placeholder="Paste the AI's reply here"></textarea>
<button id="back">Restore</button><textarea id="orig" readonly></textarea>
<script>
const $=id=>document.getElementById(id);
const call=async(path,body)=>{const r=await fetch(path,{method:'POST',headers:{'X-Paste-Safe':'1'},body:JSON.stringify(body)});
 const j=await r.json();if(!r.ok)throw new Error(j.error);return j};
const clear=()=>{$('out').value='';$('imgs').replaceChildren()};
const read=f=>new Promise((ok,no)=>{const r=new FileReader();r.onload=()=>ok(r.result.split(',')[1]);r.onerror=no;r.readAsDataURL(f)});
$('t').oninput=()=>{if($('t').value)$('f').value=''};
$('f').onchange=()=>{if($('f').files.length)$('t').value=''};
$('hide').onclick=async()=>{clear();$('msg').textContent='Working...';try{
 const f=$('f').files[0];
 const j=await call('/hide',f?{name:f.name,data:await read(f)}:{text:$('t').value});
 $('out').value=j.text;
 j.images.forEach((src,i)=>{const im=new Image();im.src=src;const a=document.createElement('a');a.href=src;
  a.download='safe-'+(i+1)+'.png';a.textContent='Download safe image';$('imgs').append(im,a)});
 $('msg').textContent=j.note}catch(e){$('msg').textContent='NOT MASKED, do not send: '+e.message}};
$('copy').onclick=()=>navigator.clipboard.writeText($('out').value);
$('back').onclick=async()=>{$('orig').value='';try{$('orig').value=(await call('/restore',{text:$('r').value})).text}catch(e){$('msg').textContent='Restore failed: '+e.message}};
$('forget').onclick=async()=>{await call('/forget',{});clear();['t','f','r','orig'].forEach(i=>$(i).value='');$('msg').textContent='Cleared.'};
</script>"""


def hide(req):
    images, texts = [], []
    if req.get("data") is None:
        texts.append(mask(req["text"], vault=vault, locales="all")[0])
    else:
        raw, name = base64.b64decode(req["data"], validate=True), req["name"].lower()
        if name.endswith(".pdf"):
            has_py_pdf = all(
                importlib.util.find_spec(pkg) is not None
                for pkg in ("PIL", "rapidocr_onnxruntime", "pypdf", "pypdfium2")
            )
            has_poppler = bool(shutil.which("pdftotext") and shutil.which("pdftoppm"))
            if not (has_py_pdf or (has_poppler and importlib.util.find_spec("PIL") and importlib.util.find_spec("rapidocr_onnxruntime"))):
                raise ImportError("missing pdf/vision extras")
            from vaultproxy.vision.pdf import process_pdf_bytes_async

            parts, degraded, _ = asyncio.run(process_pdf_bytes_async(raw, vault, strict_mode=True))
            if degraded:
                raise ValueError("the PDF could not be fully checked")
            for part in parts:
                if part["type"] == "text":
                    texts.append(part["text"])
                else:
                    images.append(part["image_url"]["url"])
        elif name.endswith((".png", ".jpg", ".jpeg", ".webp")):
            if not (importlib.util.find_spec("PIL") and importlib.util.find_spec("rapidocr_onnxruntime")):
                raise ImportError("missing vision extras")
            from vaultproxy.api import mask_image

            png, _, result = mask_image(raw, vault=vault, strict_mode=True)
            if result.degraded:
                raise ValueError("the image could not be fully checked")
            images.append("data:image/png;base64," + base64.b64encode(png).decode())
        else:
            text = raw.decode("utf-8")  # other binary files fail here, on purpose
            if "\0" in text:
                raise ValueError("unsupported file type")
            texts.append(mask(text, vault=vault, locales="all")[0])
    note = "Done."
    return {"text": "\n".join(texts), "images": images, "note": note + (" Check images by eye." if images else "")}


class Handler(BaseHTTPRequestHandler):
    def send(self, code, body, kind="application/json"):
        self.send_response(code)
        self.send_header("Content-Type", kind + "; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def local(self):  # blocks DNS rebinding: only our own address may talk to us
        return self.headers.get("Host") in (f"127.0.0.1:{PORT}", f"localhost:{PORT}")

    def do_GET(self):
        if self.local() and self.path == "/":
            self.send(200, PAGE.encode(), "text/html")
        else:
            self.send(404, b"{}")

    def _drain_ready(self):
        # Drain already-arrived bytes without blocking so Windows does not RST on close.
        remaining = MAX_BODY
        try:
            while remaining > 0:
                ready, _, _ = select.select([self.connection], [], [], 0.0)
                if not ready:
                    break
                chunk = self.connection.recv(min(65536, remaining))
                if not chunk:
                    break
                remaining -= len(chunk)
        except OSError:
            pass

    def do_POST(self):
        global vault
        # The custom header means another website cannot call this without a CORS preflight.
        origin = self.headers.get("Origin")
        host = self.headers.get("Host", "")
        origin_ok = origin is None or origin in (f"http://{host}", f"https://{host}")
        if not self.local() or not origin_ok or self.headers.get("X-Paste-Safe") != "1":
            # Read the body first: closing with unread data aborts the connection on Windows.
            length = self.headers.get("Content-Length", "")
            if length.isascii() and length.isdigit():
                self.rfile.read(min(int(length), MAX_BODY))
            else:
                self._drain_ready()
            return self.send(403, b'{"error":"forbidden"}')
        try:
            cl_values = self.headers.get_all("Content-Length") or []
            if len(cl_values) > 1:
                self._drain_ready()
                raise ValueError("invalid Content-Length")
            try:
                size = int(cl_values[0]) if cl_values else 0
            except ValueError:
                self._drain_ready()
                raise ValueError("invalid Content-Length") from None
            if size < 0:
                self._drain_ready()
                raise ValueError("invalid Content-Length")
            if size > MAX_BODY:
                self._drain_ready()
                raise ValueError("file too large (about 10 MB max)")
            req = json.loads(self.rfile.read(size))
            if self.path == "/hide":
                out = hide(req)
            elif self.path == "/restore":
                out = {"text": restore(req["text"], vault)}
            elif self.path == "/forget":
                vault, out = RequestVault(), {}
            else:
                return self.send(404, b'{"error":"not found"}')
            self.send(200, json.dumps(out).encode())
        except ImportError:
            self.send(400, b'{"error":"images and PDFs need: pip install \\"vaultproxy[vision,pdf]\\""}')
        except Exception as exc:  # never echo the input back
            reason = str(exc) if type(exc) is ValueError else type(exc).__name__
            self.send(400, json.dumps({"error": reason}).encode())

    def log_message(self, *args):  # log nothing
        pass


if __name__ == "__main__":
    print(f"Paste Safe: open http://127.0.0.1:{PORT}  (Ctrl+C to stop)")
    HTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
