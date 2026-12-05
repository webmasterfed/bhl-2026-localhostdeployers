"""JSON-RPC 2.0 over stdio — the "wire" between Air and our agent.

Every message is ONE line of JSON. Three kinds of messages exist:
  * request       {"id": 5, "method": "...", "params": {...}}  -> needs an answer
  * notification  {"method": "...", "params": {...}}            -> no id, no answer
  * response      {"id": 5, "result": {...}} or {"id": 5, "error": {...}}

Air sends us requests (initialize, session/prompt...) and notifications
(session/cancel). WE also send Air requests (session/request_permission) and
wait for its response — that is what `request()` + `_pending` are for.
"""
import asyncio
import itertools
import json
import logging
from typing import Any, Awaitable, Callable, Dict, Optional

log = logging.getLogger("jsonrpc")

Handler = Callable[[dict], Awaitable[Any]]


class RpcError(Exception):
    """Raise inside a handler to send a JSON-RPC error back to Air."""

    def __init__(self, code: int, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603


class Connection:
    def __init__(self, reader, writer):
        self._reader = reader            # binary stdin
        self._writer = writer            # binary REAL stdout (protocol only)
        self._write_lock = asyncio.Lock()
        self._ids = itertools.count(100)  # ids for OUR requests to Air
        self._pending: Dict[int, asyncio.Future] = {}
        self._handlers: Dict[str, Handler] = {}
        self._tasks = set()

    def on(self, method: str, handler: Handler) -> None:
        """Register the function that handles one method name."""
        self._handlers[method] = handler

    # ---------- sending ----------
    async def _send(self, msg: dict) -> None:
        line = json.dumps(msg, ensure_ascii=False) + "\n"
        async with self._write_lock:  # never mix two messages on one line
            self._writer.write(line.encode("utf-8"))
            self._writer.flush()
        log.debug("-> %s", line.strip()[:500])

    async def notify(self, method: str, params: dict) -> None:
        await self._send({"jsonrpc": "2.0", "method": method, "params": params})

    async def request(self, method: str, params: dict) -> Any:
        """Send a request to Air and wait for its answer."""
        req_id = next(self._ids)
        fut = asyncio.get_running_loop().create_future()
        self._pending[req_id] = fut
        await self._send({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params})
        try:
            return await fut
        finally:
            self._pending.pop(req_id, None)

    # ---------- receiving ----------
    async def serve_forever(self) -> None:
        """Read lines until Air closes stdin."""
        loop = asyncio.get_running_loop()
        while True:
            # readline() blocks, so run it in a thread; works on macOS, Linux and Windows.
            raw = await loop.run_in_executor(None, self._reader.readline)
            if not raw:
                log.info("stdin closed, shutting down")
                break
            raw = raw.strip()
            if not raw:
                continue
            log.debug("<- %s", raw[:500])
            try:
                msg = json.loads(raw)
            except json.JSONDecodeError:
                log.error("ignoring line that is not JSON: %r", raw[:200])
                continue
            self._dispatch(msg)
        for task in list(self._tasks):
            task.cancel()

    def _dispatch(self, msg: dict) -> None:
        if "method" in msg:
            # Handle each incoming request in its own task, so a long
            # session/prompt does not block session/cancel from arriving.
            task = asyncio.ensure_future(self._handle_incoming(msg))
            self._tasks.add(task)
            task.add_done_callback(self._tasks.discard)
        elif "id" in msg:
            fut: Optional[asyncio.Future] = self._pending.get(msg["id"])
            if fut is None or fut.done():
                log.warning("response for unknown id %s", msg.get("id"))
            elif "error" in msg:
                fut.set_exception(RpcError(msg["error"].get("code", 0), msg["error"].get("message", "")))
            else:
                fut.set_result(msg.get("result"))

    async def _handle_incoming(self, msg: dict) -> None:
        method, msg_id = msg["method"], msg.get("id")
        handler = self._handlers.get(method)
        try:
            if handler is None:
                raise RpcError(METHOD_NOT_FOUND, f"method not found: {method}")
            result = await handler(msg.get("params") or {})
            if msg_id is not None:
                await self._send({"jsonrpc": "2.0", "id": msg_id, "result": result})
        except RpcError as e:
            if msg_id is not None:
                await self._send({"jsonrpc": "2.0", "id": msg_id, "error": {"code": e.code, "message": e.message}})
            else:
                log.warning("notification %s failed: %s", method, e.message)
        except Exception as e:  # never crash the server because of one message
            log.exception("handler for %s crashed", method)
            if msg_id is not None:
                await self._send({"jsonrpc": "2.0", "id": msg_id,
                                  "error": {"code": INTERNAL_ERROR, "message": str(e)}})
