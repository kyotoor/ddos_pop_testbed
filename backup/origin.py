import argparse
import asyncio
import threading

import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

import config


app = FastAPI(title="DDoS testbed origin")
stats_lock = threading.Lock()
stats = {"requests": 0, "body_bytes": 0}
HTTP_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"]


@app.get("/__origin__/health")
async def health():
    return {"status": "ok"}


@app.get("/__origin__/stats")
async def get_stats():
    with stats_lock:
        return dict(stats)


@app.api_route("/", methods=HTTP_METHODS)
@app.api_route("/{path:path}", methods=HTTP_METHODS)
async def handle_request(request: Request, path: str = ""):
    body = await request.body()
    try:
        delay_ms = float(request.query_params.get("delay_ms", "0"))
    except ValueError:
        return JSONResponse({"detail": "delay_ms must be a number"}, status_code=400)
    if not 0 <= delay_ms <= 5000:
        return JSONResponse({"detail": "delay_ms must be between 0 and 5000"}, status_code=400)

    with stats_lock:
        stats["requests"] += 1
        stats["body_bytes"] += len(body)

    if delay_ms:
        await asyncio.sleep(delay_ms / 1000)

    client_ip = request.headers.get("x-forwarded-for")
    if client_ip is None and request.client is not None:
        client_ip = request.client.host
    return {
        "ok": True,
        "method": request.method,
        "path": "/" + path,
        "client_ip": client_ip,
        "body_bytes": len(body),
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default=config.ORIGIN_HOST)
    parser.add_argument("--port", type=int, default=config.ORIGIN_PORT)
    parser.add_argument("--access-log", action="store_true")
    args = parser.parse_args()
    uvicorn.run(app, host=args.host, port=args.port, access_log=args.access_log)


if __name__ == "__main__":
    main()
