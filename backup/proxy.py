import argparse
import threading
import time
from urllib.parse import urlsplit

import requests
import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response
from starlette.concurrency import run_in_threadpool

import config
import proxy_policy


app = FastAPI(title="DDoS testbed proxy")
HTTP_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"]
HOP_BY_HOP_HEADERS = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
}
origin_url = config.PROXY_ORIGIN_URL.rstrip("/")
thread_local = threading.local()
stats_lock = threading.Lock()
stats = {"requests": 0, "forwarded": 0, "blocked": 0, "upstream_errors": 0}
policy_cache = {}


def filtered_headers(headers, excluded_headers):
    connection_value = next(
        (
            value
            for key, value in headers.items()
            if key.lower() == "connection"
        ),
        "",
    )
    connection_headers = {
        value.strip().lower()
        for value in connection_value.split(",")
        if value.strip()
    }
    excluded = HOP_BY_HOP_HEADERS | connection_headers | excluded_headers
    return {
        key: value
        for key, value in headers.items()
        if key.lower() not in excluded
    }


def get_session():
    if not hasattr(thread_local, "session"):
        thread_local.session = requests.Session()
        thread_local.session.trust_env = False
    return thread_local.session


def get_policy(client_ip):
    try:
        path = proxy_policy.policy_path(client_ip)
    except ValueError:
        return None
    now = time.monotonic()
    cached = policy_cache.get(client_ip)
    if cached is not None and now < cached[0]:
        return cached[2]

    next_check = now + config.PROXY_POLICY_POLL_INTERVAL
    try:
        stat = path.stat()
        signature = (stat.st_mtime_ns, stat.st_size, stat.st_ino)
    except OSError:
        policy_cache[client_ip] = (next_check, None, None)
        return None

    if cached is not None and cached[1] == signature:
        policy_cache[client_ip] = (next_check, signature, cached[2])
        return cached[2]

    policy = proxy_policy.load_policy(client_ip)
    policy_cache[client_ip] = (next_check, signature, policy)
    return policy


def forward_request(method, url, headers, body):
    response = get_session().request(
        method=method,
        url=url,
        headers=headers,
        data=body,
        timeout=config.PROXY_REQUEST_TIMEOUT,
        allow_redirects=False,
    )
    content = response.content
    response_headers = filtered_headers(
        response.headers, {"content-encoding", "content-length"}
    )
    status_code = response.status_code
    response.close()
    return status_code, response_headers, content


@app.get("/__proxy__/health")
async def health():
    return {"status": "ok", "origin": origin_url}


@app.get("/__proxy__/stats")
async def get_stats():
    with stats_lock:
        return dict(stats)


@app.api_route("/", methods=HTTP_METHODS)
@app.api_route("/{path:path}", methods=HTTP_METHODS)
async def proxy_request(request: Request, path: str = ""):
    client_ip = request.client.host if request.client is not None else "unknown"
    with stats_lock:
        stats["requests"] += 1

    policy = get_policy(client_ip)
    if (
        policy is not None
        and policy.get("blocked") is True
        and float(policy.get("expires_at", 0.0)) > time.time()
    ):
        with stats_lock:
            stats["blocked"] += 1
        return JSONResponse(
            {"detail": "blocked by flow detector", "client_ip": client_ip},
            status_code=429,
        )

    body = await request.body()
    request_headers = filtered_headers(
        request.headers, {"content-length", "host"}
    )
    request_headers["accept-encoding"] = "identity"
    request_headers["x-forwarded-for"] = client_ip
    request_headers["x-forwarded-proto"] = request.url.scheme
    request_headers["x-forwarded-host"] = request.headers.get("host", "")

    raw_path = request.scope.get("raw_path", b"/").decode("ascii")
    query_string = request.scope.get("query_string", b"").decode("ascii")
    target_url = origin_url + raw_path
    if query_string:
        target_url += "?" + query_string

    try:
        status_code, response_headers, content = await run_in_threadpool(
            forward_request,
            request.method,
            target_url,
            request_headers,
            body,
        )
    except requests.RequestException as error:
        with stats_lock:
            stats["upstream_errors"] += 1
        return JSONResponse(
            {"detail": "origin unavailable", "error": str(error)},
            status_code=502,
        )

    with stats_lock:
        stats["forwarded"] += 1
    return Response(content=content, status_code=status_code, headers=response_headers)


def main():
    global origin_url
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default=config.PROXY_HOST)
    parser.add_argument("--port", type=int, default=config.PROXY_PORT)
    parser.add_argument("--origin", default=config.PROXY_ORIGIN_URL)
    parser.add_argument("--access-log", action="store_true")
    args = parser.parse_args()

    parsed_origin = urlsplit(args.origin)
    if parsed_origin.scheme not in {"http", "https"} or not parsed_origin.netloc:
        parser.error("--origin must be an http:// or https:// URL")
    origin_url = args.origin.rstrip("/")
    uvicorn.run(app, host=args.host, port=args.port, access_log=args.access_log)


if __name__ == "__main__":
    main()
