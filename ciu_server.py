#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import os
import shutil
import subprocess
import sys
import time
import uuid
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BASE = os.path.dirname(os.path.abspath(__file__))
TOKEN = os.environ.get("CIU_TOKEN", "kova")
PORT = int(os.environ.get("CIU_PORT", "8792"))
BIND = os.environ.get("CIU_BIND", "0.0.0.0")
KS = os.environ.get("CIU_KS", os.path.join(BASE, "kova.jks"))
KS_PASS = os.environ.get("CIU_KS_PASS", "kovapad")
ALIAS = os.environ.get("CIU_ALIAS", "kovapad")
WORK = os.environ.get("CIU_WORK", "/tmp/ciu_work")
MAX_MB = int(os.environ.get("CIU_MAX_MB", "300"))

PAGE = """<!DOCTYPE html><html lang="zh"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>APK 去云注入验证</title>
<style>
body{background:#101318;color:#dfe6f0;font:15px/1.6 system-ui,-apple-system,"Noto Sans CJK SC",sans-serif;margin:0;padding:24px}
.box{max-width:620px;margin:0 auto;background:#171c24;border:1px solid #263040;border-radius:14px;padding:22px}
h1{font-size:19px;margin:0 0 6px}
p.hint{color:#8b98a8;font-size:13px;margin:0 0 18px}
input[type=file],input[type=password]{width:100%;box-sizing:border-box;background:#0d1016;border:1px solid #2b3648;border-radius:10px;padding:10px;color:#dfe6f0;margin-bottom:10px}
button{width:100%;padding:12px;border:0;border-radius:10px;background:#2f7cf6;color:#fff;font-size:15px;font-weight:600}
button:disabled{background:#2b3648;color:#7b8798}
#log{margin-top:14px;white-space:pre-wrap;font:12px/1.5 ui-monospace,monospace;color:#8fd6a0;background:#0b0e13;border-radius:10px;padding:10px;min-height:40px;max-height:260px;overflow:auto}
</style></head><body>
<div class="box">
<h1>APK 去 CloudInject 验证</h1>
<p class="hint">上传原始安装包 → 自动删除 &lt;application android:name&gt; 壳类 + assets 里的云注入插件 → zipalign + 重签 → 直接下载。</p>
<input type="password" id="token" placeholder="访问口令">
<input type="file" id="apk" accept=".apk">
<button id="go" onclick="run()">开始处理</button>
<div id="log">待选择文件…</div>
</div>
<script>
async function run(){
  const f = document.getElementById('apk').files[0];
  const t = document.getElementById('token').value;
  const log = document.getElementById('log');
  if(!f){ log.textContent = '请先选择 APK'; return; }
  document.getElementById('go').disabled = true;
  log.textContent = '上传中… ' + (f.size/1048576).toFixed(1) + ' MB';
  try{
    const t0 = Date.now();
    const r = await fetch('strip', {method:'POST', headers:{'X-Token':t}, body:f});
    if(!r.ok){ log.textContent = '失败 ' + r.status + '\n' + (await r.text()); }
    else{
      const b = await r.blob();
      const cd = r.headers.get('Content-Disposition') || '';
      const m = cd.match(/filename="([^"]+)"/);
      const name = m ? m[1] : 'clean.apk';
      const a = document.createElement('a');
      a.href = URL.createObjectURL(b); a.download = name; a.click();
      log.textContent = '完成 ' + (b.size/1048576).toFixed(1) + ' MB, 用时 ' + ((Date.now()-t0)/1000).toFixed(1) + 's\n' + (r.headers.get('X-Ciu-Log') ? decodeURIComponent(r.headers.get('X-Ciu-Log')) : '');
    }
  }catch(e){ log.textContent = '异常: ' + e; }
  document.getElementById('go').disabled = false;
}
</script></body></html>"""


class Handler(BaseHTTPRequestHandler):
    server_version = "ciu-strip/1.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        sys.stderr.write("[%s] %s\n" % (time.strftime("%H:%M:%S"), fmt % args))

    def _deny(self, code, msg):
        body = msg.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/" or self.path.startswith("/?"):
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            body = PAGE.encode("utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self._deny(404, "not found")

    def _token_ok(self):
        if not TOKEN:
            return True
        got = self.headers.get("X-Token")
        if not got:
            q = urllib.parse.urlparse(self.path).query
            got = urllib.parse.parse_qs(q).get("token", [""])[0]
        return got == TOKEN

    def do_POST(self):
        if not self.path.startswith("/strip"):
            return self._deny(404, "not found")
        if not self._token_ok():
            return self._deny(403, "bad token")
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length <= 0:
            return self._deny(400, "empty body")
        if length > MAX_MB * 1024 * 1024:
            return self._deny(413, "too large (>%d MB)" % MAX_MB)

        os.makedirs(WORK, exist_ok=True)
        job = uuid.uuid4().hex[:8]
        src = os.path.join(WORK, job + "_in.apk")
        dst = os.path.join(WORK, job + "_out.apk")
        try:
            left = length
            with open(src, "wb") as f:
                while left > 0:
                    chunk = self.rfile.read(min(1 << 20, left))
                    if not chunk:
                        break
                    f.write(chunk)
                    left -= len(chunk)
            if left:
                return self._deny(400, "incomplete body")

            cmd = [sys.executable, os.path.join(BASE, "ciu_strip.py"), src, dst,
                   "--ks", KS, "--ks-pass", KS_PASS, "--alias", ALIAS]
            t0 = time.time()
            p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=1200)
            out = p.stdout.decode("utf-8", "replace")
            self.log_message("job %s %.1fs rc=%d", job, time.time() - t0, p.returncode)
            if p.returncode != 0 or not os.path.exists(dst):
                return self._deny(500, out[-4000:])

            name = "clean.apk"
            for line in out.splitlines():
                if line.startswith("[+] 输出"):
                    name = os.path.basename(dst)
            size = os.path.getsize(dst)
            self.send_response(200)
            self.send_header("Content-Type", "application/vnd.android.package-archive")
            self.send_header("Content-Length", str(size))
            self.send_header("Content-Disposition", 'attachment; filename="%s"' % name)
            self.send_header("X-Ciu-Log", urllib.parse.quote(out[-1200:]))
            self.end_headers()
            with open(dst, "rb") as f:
                shutil.copyfileobj(f, self.wfile, 1 << 20)
        except subprocess.TimeoutExpired:
            self._deny(504, "processing timeout")
        except Exception as e:
            self._deny(500, "error: %r" % (e,))
        finally:
            for f in (src, dst):
                try:
                    os.remove(f)
                except OSError:
                    pass


def main():
    os.makedirs(WORK, exist_ok=True)
    if not os.path.exists(KS):
        sys.stderr.write("keystore 不存在: %s\n先跑 deploy.sh 生成\n" % KS)
        sys.exit(1)
    print("ciu-strip listening on %s:%d (token=%s)" % (BIND, PORT, "on" if TOKEN else "off"))
    ThreadingHTTPServer((BIND, PORT), Handler).serve_forever()


if __name__ == "__main__":
    main()
