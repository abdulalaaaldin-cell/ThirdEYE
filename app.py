"""
ThirdEYE desktop launcher.

Double-click ThirdEYE.exe (or run `python app.py`):
  1. A splash screen with the logo appears.
  2. The FastAPI backend starts in the background on 127.0.0.1 (this computer only).
  3. The window switches to the app. Closing the window stops everything.

Options (for development):
  python app.py --browser   open in the normal web browser instead of an app window
"""
import base64
import os
import socket
import sys
import threading
import time
import webbrowser

# A windowed .exe has no console: send prints/logs to a file instead of crashing.
if getattr(sys, "frozen", False) and (sys.stdout is None or sys.stderr is None):
    _log = open(os.path.join(os.path.dirname(os.path.abspath(sys.executable)), "thirdeye.log"),
                "a", encoding="utf-8", buffering=1)
    sys.stdout = sys.stdout or _log
    sys.stderr = sys.stderr or _log

import uvicorn                     # noqa: E402
from config import RESOURCE_DIR    # noqa: E402  (also loads .env)
import main                        # noqa: E402

HOST = "127.0.0.1"                 # never listen on the network, only this laptop
APP_TITLE = "Third EYE"
SPLASH_MIN_SECONDS = 3.2   # long enough to see the eye open


def free_port(preferred=8000):
    for port in [preferred] + list(range(8001, 8100)) + [0]:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind((HOST, port))
                return s.getsockname()[1]
            except OSError:
                continue
    raise RuntimeError("No free port found")


def start_server(port):
    config = uvicorn.Config(main.app, host=HOST, port=port, log_config=None, access_log=False)
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    return server


def wait_until_up(port, timeout=30):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection((HOST, port), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.15)
    return False


def _data_uri(name):
    path = os.path.join(RESOURCE_DIR, "assets", name)
    try:
        with open(path, "rb") as f:
            return "data:image/png;base64," + base64.b64encode(f.read()).decode()
    except OSError:
        return ""


_SPLASH = """<!DOCTYPE html><html><head><meta charset="utf-8"><style>
  html,body{margin:0;height:100%;background:#020604;color:#7fa08a;font-family:'Segoe UI',Arial,sans-serif;overflow:hidden}
  .c{height:100%;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:26px}
  .bg{position:fixed;inset:0;background:radial-gradient(circle at 50% 42%,rgba(76,250,47,.10),transparent 55%);opacity:0;animation:fade 1.6s .3s ease-out forwards}
  svg.eye{width:min(300px,60vw);overflow:visible;filter:drop-shadow(0 0 10px rgba(76,250,47,.55))}
  /* the eye opens: the lids (clip) grow from a thin line to the full almond */
  .lid{transform-origin:100px 50px;transform:scaleY(.03);animation:open 1.7s .25s cubic-bezier(.6,0,.25,1) forwards}
  @keyframes open{0%{transform:scaleY(.03)}55%{transform:scaleY(.35)}70%{transform:scaleY(.25)}100%{transform:scaleY(1)}}
  .outline{fill:none;stroke:#4cfa2f;stroke-width:3;stroke-dasharray:260;stroke-dashoffset:260;animation:draw 1s ease-out forwards}
  @keyframes draw{to{stroke-dashoffset:0}}
  .iris{animation:look 2.4s 2s ease-in-out infinite;transform-origin:100px 50px}
  @keyframes look{0%,100%{transform:translateX(0)}25%{transform:translateX(-14px)}55%{transform:translateX(14px)}75%{transform:translateX(0)}}
  .ring{fill:none;stroke:#4cfa2f;stroke-width:1;opacity:.35;transform-origin:100px 50px;animation:spin 6s linear infinite}
  @keyframes spin{to{transform:rotate(360deg)}}
  img{width:min(520px,76vw);opacity:0;animation:fade 1s 1.7s ease-out forwards}
  @keyframes fade{to{opacity:1}}
  .bar{width:260px;height:3px;background:#173a24;border-radius:2px;overflow:hidden}
  .bar span{display:block;height:100%;width:40%;background:#4cfa2f;animation:run 1.1s ease-in-out infinite}
  @keyframes run{0%{transform:translateX(-100%)}100%{transform:translateX(260%)}}
  p{margin:0;font-size:13px;letter-spacing:.6px}
</style></head><body><div class="bg"></div><div class="c">
  <svg class="eye" viewBox="0 0 200 100" aria-hidden="true">
    <defs>
      <clipPath id="lids"><path class="lid" d="M8 50 Q100 -22 192 50 Q100 122 8 50 Z"/></clipPath>
      <radialGradient id="irisG" cx="50%" cy="45%" r="55%">
        <stop offset="0" stop-color="#b9ff9e"/><stop offset=".45" stop-color="#4cfa2f"/><stop offset="1" stop-color="#0d4a12"/>
      </radialGradient>
    </defs>
    <path class="outline" d="M8 50 Q100 -22 192 50 Q100 122 8 50 Z"/>
    <g clip-path="url(#lids)">
      <rect x="0" y="0" width="200" height="100" fill="#031207"/>
      <g class="iris">
        <circle cx="100" cy="50" r="30" fill="url(#irisG)"/>
        <circle class="ring" cx="100" cy="50" r="24" stroke-dasharray="6 5"/>
        <circle cx="100" cy="50" r="12" fill="#020604"/>
        <circle cx="108" cy="42" r="5" fill="#e9ffe0" opacity=".9"/>
      </g>
    </g>
  </svg>
  <img src="LOGO_URI" alt="Third EYE">
  <div class="bar"><span></span></div>
  <p id="msg">Starting secure engine&hellip;</p>
</div></body></html>"""


def splash_html():
    # A plain string (not an f-string) so the CSS braces need no escaping
    return _SPLASH.replace("LOGO_URI", _data_uri("logo.png"))


def error_html(msg):
    return f"""<html><body style="background:#020604;color:#e6f5ea;font-family:Segoe UI,Arial;padding:40px">
<h2 style="color:#c9465b">ThirdEYE could not start</h2><p>{msg}</p>
<p style="color:#7fa08a">Details are in thirdeye.log next to the program.</p></body></html>"""


class _Api:
    """Exposed to the page as window.pywebview.api — lets the dashboard open a
    native 'choose folder' dialog, which a WebView2 file input can't do reliably."""
    def __init__(self):
        self._window = None

    def pick_folder(self):
        import webview
        res = self._window.create_file_dialog(webview.FOLDER_DIALOG)
        if not res:
            return ""
        return res[0] if isinstance(res, (list, tuple)) else res

    def pick_files(self):
        import webview
        res = self._window.create_file_dialog(
            webview.OPEN_DIALOG, allow_multiple=True,
            file_types=("Data files (*.csv;*.tsv;*.txt;*.json)", "All files (*.*)"),
        )
        if not res:
            return ""
        if isinstance(res, (list, tuple)):
            return "\n".join(res)
        return res


def run_window():
    import webview  # pywebview (uses Microsoft Edge WebView2 on Windows)

    port = free_port()
    api = _Api()
    window = webview.create_window(
        APP_TITLE, html=splash_html(), width=1280, height=860, min_size=(900, 620),
        background_color="#020604", text_select=True, js_api=api,
    )
    api._window = window

    def boot():
        started = time.time()
        start_server(port)
        ok = wait_until_up(port)
        left = SPLASH_MIN_SECONDS - (time.time() - started)
        if left > 0:
            time.sleep(left)
        if ok:
            window.load_url(f"http://{HOST}:{port}/ui/")
        else:
            window.load_html(error_html("The local server did not start in time."))

    # On Windows pywebview loads the icon with System.Drawing.Icon, which only accepts .ico:
    # a .png there throws a .NET ArgumentException that kills the whole program silently.
    icon = os.path.join(RESOURCE_DIR, "assets", "icon.ico" if sys.platform == "win32" else "icon.png")
    webview.start(boot, icon=icon if os.path.exists(icon) else None, private_mode=False,
                  storage_path=os.path.join(os.path.expanduser("~"), ".thirdeye_webview"))
    # window closed -> the server thread is a daemon and ends with the process


def run_browser():
    port = free_port()
    start_server(port)
    if wait_until_up(port):
        url = f"http://{HOST}:{port}/ui/"
        print(f"ThirdEYE is running at {url}  (press Ctrl+C to stop)")
        webbrowser.open(url)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    if "--browser" in sys.argv:
        run_browser()
    else:
        try:
            run_window()
        except Exception as e:  # no WebView2 / pywebview problem -> still usable in the browser
            print(f"App window failed ({e}); opening in the web browser instead.")
            run_browser()
