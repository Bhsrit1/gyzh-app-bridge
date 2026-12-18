"""Zero-dependency RFC 6455 WebSocket client and CDP endpoint scanner/evaluator."""
import base64
import json
import os
import socket
import struct
import time
import urllib.parse
import urllib.request


class SimpleCDPWebSocket:
    def __init__(self, ws_url: str, timeout: float = 10.0):
        parsed = urllib.parse.urlparse(ws_url)
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or 80
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.settimeout(timeout)

        key = base64.b64encode(os.urandom(16)).decode("ascii")
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n\r\n"
        )
        self.sock.sendall(req.encode("ascii"))

        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise RuntimeError("WebSocket handshake closed unexpectedly")
            buf += chunk
        header, self._leftover = buf.split(b"\r\n\r\n", 1)
        if b"101" not in header.splitlines()[0]:
            raise RuntimeError(f"WebSocket handshake rejected: {header.splitlines()[0]!r}")

    def _read_exact(self, n: int) -> bytes:
        while len(self._leftover) < n:
            chunk = self.sock.recv(max(4096, n - len(self._leftover)))
            if not chunk:
                raise EOFError("WebSocket closed")
            self._leftover += chunk
        out, self._leftover = self._leftover[:n], self._leftover[n:]
        return out

    def send_text(self, text: str):
        data = text.encode("utf-8")
        mask = os.urandom(4)
        length = len(data)
        header = bytearray([0x81])
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", length))
        header.extend(mask)
        masked = bytes(b ^ mask[i & 3] for i, b in enumerate(data))
        self.sock.sendall(bytes(header) + masked)

    def recv_text(self) -> str:
        fragments = []
        while True:
            b1, b2 = self._read_exact(2)
            fin = (b1 & 0x80) != 0
            opcode = b1 & 0x0F
            masked = (b2 & 0x80) != 0
            length = b2 & 0x7F
            if length == 126:
                length = struct.unpack("!H", self._read_exact(2))[0]
            elif length == 127:
                length = struct.unpack("!Q", self._read_exact(8))[0]
            mask = self._read_exact(4) if masked else None
            payload = self._read_exact(length)
            if mask:
                payload = bytes(b ^ mask[i & 3] for i, b in enumerate(payload))
            if opcode == 0x8:
                raise EOFError("WebSocket close frame")
            if opcode == 0x9:
                self._send_pong(payload)
                continue
            if opcode == 0xA:
                continue
            fragments.append(payload)
            if fin:
                return b"".join(fragments).decode("utf-8", "replace")

    def _send_pong(self, payload: bytes):
        mask = os.urandom(4)
        header = bytes([0x8A, 0x80 | len(payload)]) + mask
        masked = bytes(b ^ mask[i & 3] for i, b in enumerate(payload))
        self.sock.sendall(header + masked)

    def close(self):
        try:
            self.sock.close()
        except Exception:
            pass


def scan_cdp_ports(ports=None):
    ports = ports or list(range(9222, 9232))
    found = []
    for p in ports:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{p}/json/version", timeout=0.25) as resp:
                ver = json.loads(resp.read().decode("utf-8", "ignore"))
            with urllib.request.urlopen(f"http://127.0.0.1:{p}/json/list", timeout=0.25) as resp:
                tabs = json.loads(resp.read().decode("utf-8", "ignore"))
            found.append({
                "port": p,
                "browser": ver.get("Browser", ""),
                "tabs": [
                    {
                        "id": t.get("id", ""),
                        "title": t.get("title", ""),
                        "url": t.get("url", ""),
                        "type": t.get("type", ""),
                        "wsUrl": t.get("webSocketDebuggerUrl", ""),
                    }
                    for t in tabs[:20]
                ],
            })
        except Exception:
            pass
    return found


def eval_cdp(args: dict) -> dict:
    port = int(args.get("port", 9222))
    expression = args.get("expression", "")
    if not expression:
        return {"ok": False, "error": "Missing expression"}
    url_filter = (args.get("url_filter") or "").lower()
    title_filter = (args.get("title_filter") or "").lower()
    await_promise = bool(args.get("await_promise", True))
    timeout = float(args.get("timeout_sec", 10.0))

    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/json/list", timeout=2.0) as resp:
            tabs = json.loads(resp.read().decode("utf-8", "ignore"))
    except Exception as e:
        return {"ok": False, "layer": "L1_CDP", "error": f"Cannot reach CDP port {port}: {e}"}

    candidates = [t for t in tabs if t.get("webSocketDebuggerUrl")]
    pages = [t for t in candidates if t.get("type") == "page"]
    pool = pages or candidates

    target = None
    for t in pool:
        u = (t.get("url") or "").lower()
        ti = (t.get("title") or "").lower()
        if url_filter and url_filter not in u:
            continue
        if title_filter and title_filter not in ti:
            continue
        target = t
        break
    if not target:
        return {
            "ok": False,
            "layer": "L1_CDP",
            "error": "No matching CDP target",
            "available": [{"title": t.get("title"), "url": t.get("url"), "type": t.get("type")} for t in pool[:10]],
        }

    ws = None
    t0 = time.time()
    try:
        ws = SimpleCDPWebSocket(target["webSocketDebuggerUrl"], timeout=timeout)
        ws.send_text(json.dumps({
            "id": 1,
            "method": "Runtime.evaluate",
            "params": {
                "expression": expression,
                "returnByValue": True,
                "awaitPromise": await_promise,
            },
        }))
        while True:
            msg = json.loads(ws.recv_text())
            if msg.get("id") == 1:
                res = msg.get("result", {})
                if "exceptionDetails" in res:
                    return {
                        "ok": False,
                        "layer": "L1_CDP",
                        "target": {"title": target.get("title"), "url": target.get("url")},
                        "exception": res["exceptionDetails"],
                    }
                val_obj = res.get("result", {})
                return {
                    "ok": True,
                    "layer": "L1_CDP",
                    "elapsedMs": round((time.time() - t0) * 1000, 1),
                    "target": {"title": target.get("title"), "url": target.get("url")},
                    "type": val_obj.get("type"),
                    "value": val_obj.get("value", val_obj.get("description")),
                }
    except Exception as e:
        return {"ok": False, "layer": "L1_CDP", "error": str(e)}
    finally:
        if ws:
            ws.close()
