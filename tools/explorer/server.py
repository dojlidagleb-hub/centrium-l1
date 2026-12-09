#!/usr/bin/env python3
"""Local Web Explorer, JSON-RPC proxy, and Demo Wallet backend for Centrium L1 v0.1."""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import signal
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from collections import OrderedDict, deque
from decimal import Decimal, InvalidOperation
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

ONE_CRX = 1_000_000_000
MAX_FAUCET_CRX = Decimal("10000")
MAX_DEMO_WALLETS = 50
MAX_POST_BYTES = 262_144
WALLET_NAME_RE = re.compile(r"^[a-zA-Z0-9_-]{1,32}$")
HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
HTML_PATH = Path(__file__).resolve().parent / "index.html"


class RateLimiter:
    """Bounded per-IP sliding-window rate limiter for public testnet endpoints."""

    def __init__(self, max_requests: int, window_secs: float, max_ips: int = 1024) -> None:
        self.max_requests = max_requests
        self.window_secs = window_secs
        self.max_ips = max_ips
        self._hits: OrderedDict[str, deque[float]] = OrderedDict()
        self._lock = threading.Lock()

    def check(self, client_ip: str, label: str) -> None:
        now = time.monotonic()
        cutoff = now - self.window_secs
        with self._lock:
            q = self._hits.get(client_ip)
            if q is None:
                if len(self._hits) >= self.max_ips:
                    self._hits.popitem(last=False)
                q = deque()
                self._hits[client_ip] = q
            else:
                self._hits.move_to_end(client_ip)

            while q and q[0] < cutoff:
                q.popleft()
            if len(q) >= self.max_requests:
                raise ExplorerError(
                    HTTPStatus.TOO_MANY_REQUESTS,
                    f"Слишком много запросов ({label}). Подождите немного.",
                )
            q.append(now)


class ExplorerError(Exception):
    """Domain error mapped cleanly to an HTTP status code and JSON body."""

    def __init__(self, status: HTTPStatus, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


def rpc_call(rpc_url: str, method: str, params: list[Any], timeout: float = 2.5) -> Any:
    req_obj: dict[str, Any] = {"jsonrpc": "2.0", "id": 1, "method": method}
    if params:
        req_obj["params"] = params
    payload = json.dumps(req_obj).encode("utf-8")
    req = urllib.request.Request(
        rpc_url,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    if "error" in data and data["error"] is not None:
        err = data["error"]
        raise RuntimeError(err.get("message") or str(err))
    return data.get("result")


def parse_crx_amount(raw: Any) -> int:
    if isinstance(raw, bool) or raw is None:
        raise ExplorerError(HTTPStatus.BAD_REQUEST, "Укажите сумму в CRX")
    try:
        dec = Decimal(str(raw).strip())
    except InvalidOperation as exc:
        raise ExplorerError(HTTPStatus.BAD_REQUEST, f"Некорректная сумма CRX: {raw}") from exc
    if dec <= 0:
        raise ExplorerError(HTTPStatus.BAD_REQUEST, "Сумма должна быть больше 0")
    scaled = dec * ONE_CRX
    if scaled != int(scaled):
        raise ExplorerError(
            HTTPStatus.BAD_REQUEST, "Поддерживается точность не более 9 знаков после запятой"
        )
    base_units = int(scaled)
    if base_units > (2**64 - 1):
        raise ExplorerError(HTTPStatus.BAD_REQUEST, "Сумма превышает u64")
    return base_units


def validate_wallet_name(name: Any) -> str:
    if not isinstance(name, str) or not WALLET_NAME_RE.fullmatch(name):
        raise ExplorerError(
            HTTPStatus.BAD_REQUEST,
            "Имя кошелька: 1-32 символа (латиница, цифры, '_' или '-')",
        )
    if name.lower() == "faucet":
        raise ExplorerError(HTTPStatus.BAD_REQUEST, "Имя 'faucet' зарезервировано")
    return name


def validate_hex64(value: Any, label: str) -> str:
    if not isinstance(value, str):
        raise ExplorerError(HTTPStatus.BAD_REQUEST, f"Ожидалась hex-строка для {label}")
    cleaned = value.strip()
    if cleaned.startswith("0x") or cleaned.startswith("0X"):
        cleaned = cleaned[2:]
    if not HEX64_RE.fullmatch(cleaned):
        raise ExplorerError(
            HTTPStatus.BAD_REQUEST, f"{label} должен содержать ровно 64 hex-символа"
        )
    return cleaned.lower()


class ExplorerState:
    def __init__(
        self,
        rpc_base_port: int,
        work_dir: Path,
        wallet_bin: Path,
        trusted_proxies: tuple[str, ...] | list[str] = (),
    ) -> None:
        self.rpc_urls = [f"http://127.0.0.1:{rpc_base_port + i}" for i in range(4)]
        self.work_dir = work_dir
        self.wallets_dir = work_dir / "wallets"
        self.wallets_dir.mkdir(parents=True, exist_ok=True)
        self.faucet_path = self.wallets_dir / "faucet.json"
        self.wallet_bin = wallet_bin
        self.trusted_proxies: set[str] = {p.strip() for p in trusted_proxies if p.strip()}
        self.op_lock = threading.Lock()
        self.write_limiter = RateLimiter(max_requests=20, window_secs=60.0)
        self.faucet_limiter = RateLimiter(max_requests=3, window_secs=60.0)

    def primary_rpc(self) -> str:
        return self.rpc_urls[0]

    def run_wallet(self, args: list[str], timeout: float = 45.0) -> Any:
        cmd = [str(self.wallet_bin), *args]
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise ExplorerError(
                HTTPStatus.GATEWAY_TIMEOUT, "Превышен таймаут подтверждения транзакции (45 с)"
            ) from exc

        if proc.returncode != 0:
            err_msg = (proc.stderr or proc.stdout or "unknown crx-wallet error").strip()
            raise ExplorerError(HTTPStatus.BAD_REQUEST, err_msg)

        out = proc.stdout.strip()
        if not out:
            return {}
        try:
            return json.loads(out)
        except json.JSONDecodeError:
            return {"raw": out}

    def wallet_path(self, name: str) -> Path:
        validated = validate_wallet_name(name)
        return self.wallets_dir / f"{validated}.json"

    def read_public_wallet_meta(self, path: Path) -> dict[str, Any]:
        raw = json.loads(path.read_text(encoding="utf-8"))
        return {
            "name": path.stem,
            "account_id": raw["account_id"],
            "is_faucet": path.stem == "faucet",
        }

    def get_overview(self) -> dict[str, Any]:
        nodes: list[dict[str, Any]] = []
        online_heights: list[int] = []
        for idx, url in enumerate(self.rpc_urls):
            try:
                fin = rpc_call(url, "crx_getFinality", [], timeout=1.5)
                online_heights.append(int(fin["finalized_height"]))
                nodes.append(
                    {
                        "name": f"node{idx}",
                        "rpc_url": url,
                        "online": True,
                        "finalized_height": fin["finalized_height"],
                        "finalized_block_hash": fin["finalized_block_hash"],
                        "finalized_state_root": fin["finalized_state_root"],
                        "finalized_timestamp_ms": fin["finalized_timestamp_ms"],
                        "has_cert": bool(fin.get("finalization_cert_hex")),
                        "last_slh_checkpoint": fin.get("last_slh_checkpoint"),
                        "chain_id": fin["chain_id"],
                        "min_base_fee": fin["min_base_fee"],
                        "undo_blocks": fin["undo_blocks"],
                        "create_account_deposit": fin["create_account_deposit"],
                    }
                )
            except Exception as exc:
                nodes.append(
                    {
                        "name": f"node{idx}",
                        "rpc_url": url,
                        "online": False,
                        "error": str(exc),
                    }
                )

        common_height: int | None = min(online_heights) if online_heights else None
        common_roots: set[str] = set()
        if common_height is not None:
            for idx, node in enumerate(nodes):
                if not node["online"]:
                    continue
                if int(node["finalized_height"]) == common_height:
                    common_roots.add(node["finalized_state_root"])
                else:
                    try:
                        fin_c = rpc_call(
                            self.rpc_urls[idx], "crx_getFinality", [common_height], timeout=1.5
                        )
                        common_roots.add(fin_c["finalized_state_root"])
                    except Exception:
                        pass

        in_sync = bool(online_heights) and len(common_roots) == 1
        blocks: list[dict[str, Any]] = []
        pendings: list[dict[str, Any]] = []

        if nodes and nodes[0]["online"]:
            tip_h = int(nodes[0]["finalized_height"])
            start_h = max(0, tip_h - 11)
            for h in range(tip_h, start_h - 1, -1):
                try:
                    blk = rpc_call(self.primary_rpc(), "crx_getBlock", [h], timeout=1.5)
                    if blk is not None:
                        blk.pop("block_hex", None)
                        blocks.append(blk)
                except Exception:
                    break
            try:
                pendings = rpc_call(self.primary_rpc(), "crx_getPending", [], timeout=1.5) or []
            except Exception:
                pendings = []

        return {
            "nodes": nodes,
            "online_count": sum(1 for n in nodes if n["online"]),
            "common_height": common_height,
            "common_state_root": next(iter(common_roots)) if len(common_roots) == 1 else None,
            "in_sync": in_sync,
            "blocks": blocks,
            "pendings": pendings,
        }

    def list_wallets(self) -> list[dict[str, Any]]:
        entries: list[dict[str, Any]] = []
        paths = sorted(self.wallets_dir.glob("*.json"), key=lambda p: (p.stem != "faucet", p.stem))
        for path in paths:
            try:
                meta = self.read_public_wallet_meta(path)
                state = rpc_call(
                    self.primary_rpc(), "crx_getAccount", [meta["account_id"]], timeout=1.5
                )
                meta["state"] = state
                entries.append(meta)
            except Exception as exc:
                entries.append(
                    {
                        "name": path.stem,
                        "account_id": None,
                        "is_faucet": path.stem == "faucet",
                        "state": None,
                        "error": str(exc),
                    }
                )
        return entries

    def create_wallet(self, body: dict[str, Any]) -> dict[str, Any]:
        name = validate_wallet_name(body.get("name"))
        if not self.faucet_path.exists():
            raise ExplorerError(HTTPStatus.SERVICE_UNAVAILABLE, "Кран faucet.json не найден")
        target = self.wallet_path(name)
        if target.exists():
            raise ExplorerError(HTTPStatus.CONFLICT, f"Кошелёк '{name}' уже существует")

        with self.op_lock:
            demo_count = sum(
                1 for p in self.wallets_dir.glob("*.json") if p.stem != "faucet"
            )
            if demo_count >= MAX_DEMO_WALLETS:
                raise ExplorerError(
                    HTTPStatus.TOO_MANY_REQUESTS,
                    f"Достигнут лимит демо-кошельков ({MAX_DEMO_WALLETS})",
                )
            if target.exists():
                raise ExplorerError(HTTPStatus.CONFLICT, f"Кошелёк '{name}' уже существует")
            keygen_res = self.run_wallet(["keygen", "--out", str(target)])
            try:
                res = self.run_wallet(
                    [
                        "create-account",
                        "--rpc",
                        self.primary_rpc(),
                        "--wallet",
                        str(self.faucet_path),
                        "--target-wallet",
                        str(target),
                        "--wait",
                    ]
                )
            except Exception:
                target.unlink(missing_ok=True)
                raise
        return {
            "name": name,
            "account_id": keygen_res.get("account_id"),
            "result": res,
        }

    def faucet_fund(self, body: dict[str, Any]) -> dict[str, Any]:
        name = validate_wallet_name(body.get("name"))
        target = self.wallet_path(name)
        if not target.exists():
            raise ExplorerError(HTTPStatus.NOT_FOUND, f"Кошелёк '{name}' не найден")
        raw_amount = body.get("amount_crx", "5000")
        try:
            dec = Decimal(str(raw_amount).strip())
        except InvalidOperation as exc:
            raise ExplorerError(HTTPStatus.BAD_REQUEST, "Некорректная сумма CRX") from exc
        if dec > MAX_FAUCET_CRX:
            raise ExplorerError(
                HTTPStatus.BAD_REQUEST, f"Максимум за один запрос крана: {MAX_FAUCET_CRX} CRX"
            )
        amount = parse_crx_amount(raw_amount)
        to_id = self.read_public_wallet_meta(target)["account_id"]

        with self.op_lock:
            res = self.run_wallet(
                [
                    "send",
                    "--rpc",
                    self.primary_rpc(),
                    "--wallet",
                    str(self.faucet_path),
                    "--to",
                    to_id,
                    "--amount",
                    str(amount),
                    "--wait",
                ]
            )
        return {"name": name, "to_id": to_id, "amount": amount, "result": res}

    def send_transfer(self, body: dict[str, Any]) -> dict[str, Any]:
        sender_name = validate_wallet_name(body.get("from"))
        sender_path = self.wallet_path(sender_name)
        if not sender_path.exists():
            raise ExplorerError(HTTPStatus.NOT_FOUND, f"Кошелёк '{sender_name}' не найден")
        to_id = validate_hex64(body.get("to_id"), "AccountId получателя")
        amount = parse_crx_amount(body.get("amount_crx"))

        with self.op_lock:
            res = self.run_wallet(
                [
                    "send",
                    "--rpc",
                    self.primary_rpc(),
                    "--wallet",
                    str(sender_path),
                    "--to",
                    to_id,
                    "--amount",
                    str(amount),
                    "--wait",
                ]
            )
        return {"from": sender_name, "to_id": to_id, "amount": amount, "result": res}

    def cancel_pending(self, body: dict[str, Any]) -> dict[str, Any]:
        wallet_name = validate_wallet_name(body.get("wallet"))
        wallet_path = self.wallet_path(wallet_name)
        if not wallet_path.exists():
            raise ExplorerError(HTTPStatus.NOT_FOUND, f"Кошелёк '{wallet_name}' не найден")
        pending_id = validate_hex64(body.get("pending_id"), "pending_id")

        with self.op_lock:
            res = self.run_wallet(
                [
                    "cancel",
                    "--rpc",
                    self.primary_rpc(),
                    "--wallet",
                    str(wallet_path),
                    "--pending-id",
                    pending_id,
                    "--wait",
                ]
            )
        return {"wallet": wallet_name, "pending_id": pending_id, "result": res}

    def wallet_action(self, action: str, body: dict[str, Any]) -> dict[str, Any]:
        wallet_name = validate_wallet_name(body.get("wallet"))
        wallet_path = self.wallet_path(wallet_name)
        if not wallet_path.exists():
            raise ExplorerError(HTTPStatus.NOT_FOUND, f"Кошелёк '{wallet_name}' не найден")

        with self.op_lock:
            res = self.run_wallet(
                [
                    action,
                    "--rpc",
                    self.primary_rpc(),
                    "--wallet",
                    str(wallet_path),
                    "--wait",
                ]
            )
        return {"action": action, "wallet": wallet_name, "result": res}


def make_handler(state: ExplorerState) -> type[BaseHTTPRequestHandler]:
    html_bytes = HTML_PATH.read_bytes()

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def send_json(self, status: HTTPStatus, payload: Any) -> None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status.value)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)

        def read_json_body(self) -> dict[str, Any]:
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError as exc:
                raise ExplorerError(HTTPStatus.BAD_REQUEST, "Некорректный Content-Length") from exc
            if length <= 0 or length > MAX_POST_BYTES:
                raise ExplorerError(
                    HTTPStatus.BAD_REQUEST, f"Размер тела должен быть от 1 до {MAX_POST_BYTES} байт"
                )
            raw = self.rfile.read(length)
            try:
                parsed = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise ExplorerError(HTTPStatus.BAD_REQUEST, f"Некорректный JSON: {exc}") from exc
            if not isinstance(parsed, dict):
                raise ExplorerError(HTTPStatus.BAD_REQUEST, "Ожидался JSON-объект")
            return parsed

        def client_ip(self) -> str:
            peer = self.client_address[0]
            if peer not in state.trusted_proxies:
                return peer
            raw_xff = self.headers.get("X-Forwarded-For") or ""
            for part in reversed(raw_xff.split(",")):
                candidate = part.strip()
                if not candidate:
                    continue
                try:
                    ipaddress.ip_address(candidate)
                except ValueError:
                    continue
                if candidate not in state.trusted_proxies:
                    return candidate
            return peer

        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            try:
                if path in ("/", "/index.html"):
                    self.send_response(HTTPStatus.OK.value)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(html_bytes)))
                    self.send_header("Cache-Control", "no-store")
                    self.end_headers()
                    self.wfile.write(html_bytes)
                    return

                if path == "/api/overview":
                    self.send_json(HTTPStatus.OK, state.get_overview())
                    return

                if path == "/api/dashboard":
                    self.send_json(
                        HTTPStatus.OK,
                        {
                            "overview": state.get_overview(),
                            "wallets": state.list_wallets(),
                        },
                    )
                    return

                if path == "/api/wallets":
                    self.send_json(HTTPStatus.OK, {"wallets": state.list_wallets()})
                    return

                if path.startswith("/api/block/"):
                    raw_h = path[len("/api/block/") :]
                    if not raw_h.isdigit():
                        raise ExplorerError(HTTPStatus.BAD_REQUEST, "Высота блока должна быть числом")
                    h = int(raw_h)
                    block = rpc_call(state.primary_rpc(), "crx_getBlock", [h])
                    if block is None:
                        raise ExplorerError(HTTPStatus.NOT_FOUND, f"Блок {h} не найден")
                    finality = rpc_call(state.primary_rpc(), "crx_getFinality", [h])
                    self.send_json(HTTPStatus.OK, {"block": block, "finality": finality})
                    return

                if path.startswith("/api/account/"):
                    acc_id = validate_hex64(path[len("/api/account/") :], "AccountId")
                    acc = rpc_call(state.primary_rpc(), "crx_getAccount", [acc_id])
                    self.send_json(HTTPStatus.OK, {"account": acc})
                    return

                self.send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown path: {path}"})
            except ExplorerError as exc:
                self.send_json(exc.status, {"error": exc.message})
            except Exception as exc:
                self.send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})

        def do_POST(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            try:
                if path == "/rpc":
                    try:
                        length = int(self.headers.get("Content-Length", "0"))
                    except ValueError as exc:
                        raise ExplorerError(
                            HTTPStatus.BAD_REQUEST, "Некорректный Content-Length"
                        ) from exc
                    if length <= 0 or length > MAX_POST_BYTES:
                        raise ExplorerError(
                            HTTPStatus.BAD_REQUEST,
                            f"Размер RPC-запроса должен быть от 1 до {MAX_POST_BYTES} байт",
                        )
                    raw_body = self.rfile.read(length)
                    req = urllib.request.Request(
                        state.primary_rpc(),
                        data=raw_body,
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    )
                    try:
                        with urllib.request.urlopen(req, timeout=10.0) as resp:
                            resp_bytes = resp.read()
                            self.send_response(resp.status)
                            self.send_header("Content-Type", "application/json; charset=utf-8")
                            self.send_header("Content-Length", str(len(resp_bytes)))
                            self.end_headers()
                            self.wfile.write(resp_bytes)
                    except urllib.error.HTTPError as http_err:
                        err_bytes = http_err.read()
                        self.send_response(http_err.code)
                        self.send_header("Content-Type", "application/json; charset=utf-8")
                        self.send_header("Content-Length", str(len(err_bytes)))
                        self.end_headers()
                        self.wfile.write(err_bytes)
                    return

                body = self.read_json_body()
                ip = self.client_ip()
                if path.startswith("/api/wallet/"):
                    state.write_limiter.check(ip, "операции кошелька")
                if path == "/api/wallet/create":
                    self.send_json(HTTPStatus.OK, state.create_wallet(body))
                elif path == "/api/wallet/faucet":
                    state.faucet_limiter.check(ip, "кран CRX")
                    self.send_json(HTTPStatus.OK, state.faucet_fund(body))
                elif path == "/api/wallet/send":
                    self.send_json(HTTPStatus.OK, state.send_transfer(body))
                elif path == "/api/wallet/cancel":
                    self.send_json(HTTPStatus.OK, state.cancel_pending(body))
                elif path == "/api/wallet/freeze":
                    self.send_json(HTTPStatus.OK, state.wallet_action("freeze", body))
                elif path == "/api/wallet/unfreeze":
                    self.send_json(HTTPStatus.OK, state.wallet_action("unfreeze", body))
                elif path == "/api/wallet/rotate":
                    self.send_json(HTTPStatus.OK, state.wallet_action("rotate", body))
                else:
                    self.send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown path: {path}"})
            except ExplorerError as exc:
                self.send_json(exc.status, {"error": exc.message})
            except Exception as exc:
                self.send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})

    return Handler


def main() -> int:
    parser = argparse.ArgumentParser(description="Centrium L1 Local Testnet Web Explorer")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--rpc-base-port", type=int, default=27600)
    parser.add_argument("--work-dir", required=True)
    parser.add_argument("--wallet-bin", required=True)
    parser.add_argument(
        "--trusted-proxy",
        action="append",
        default=[],
        help="Trusted reverse-proxy IP allowed to supply X-Forwarded-For (can be repeated)",
    )
    args = parser.parse_args()

    state = ExplorerState(
        rpc_base_port=args.rpc_base_port,
        work_dir=Path(args.work_dir),
        wallet_bin=Path(args.wallet_bin),
        trusted_proxies=args.trusted_proxy,
    )
    httpd = ThreadingHTTPServer((args.host, args.port), make_handler(state))

    def handle_sig(_signum: int, _frame: Any) -> None:
        threading.Thread(target=httpd.shutdown, daemon=True).start()

    signal.signal(signal.SIGINT, handle_sig)
    signal.signal(signal.SIGTERM, handle_sig)

    print(
        f"EXPLORER_LISTENING http://{args.host}:{args.port} (rpc_base_port={args.rpc_base_port})",
        flush=True,
    )
    try:
        httpd.serve_forever(poll_interval=0.5)
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
