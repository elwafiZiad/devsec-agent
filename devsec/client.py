"""Test client of the lab: the test application seen from another address than the maintainer's.

Everything runs on one computer, where every browser arrives from 127.0.0.1: blocking that address would lock the
maintainer out. This relay only forwards a browser to the test application from 127.0.0.2, so that a block can be
shown for real. The application reads the address on the connection itself, never in a header.
"""
import os

import httpx
from fastapi import FastAPI, Request, Response
from starlette.concurrency import run_in_threadpool

from .config import settings

ADDRESS = "127.0.0.2"
FORWARDED = ("accept", "content-type", "user-agent")
RETURNED = ("content-type", "location", "x-client-address")


def create_client(config=None, transport=None):
    config = config or settings()
    app = FastAPI(title="Poste client de test", docs_url=None, redoc_url=None, openapi_url=None)
    # In the Compose stack this container already has an address of its own.
    address = None if os.environ.get("DEVSEC_STACK") == "1" else ADDRESS
    target = os.environ.get("DEVSEC_DEMO_INTERNAL", config["demo_url"])

    def send(method, path, headers, body):
        # One connection per request: nothing, cookies included, is shared between two browsers.
        with httpx.Client(base_url=target, transport=transport or httpx.HTTPTransport(local_address=address),
                          trust_env=False, timeout=10) as client:
            return client.request(method, path, headers=headers, content=body)

    @app.api_route("/{path:path}", methods=["GET", "HEAD", "POST"])
    async def forward(request: Request, path: str):
        headers = {name: request.headers[name] for name in FORWARDED if name in request.headers}
        # Cookies ignore ports: without this choice, the dashboard session would travel to the test application.
        if "devsec_demo" in request.cookies:
            headers["cookie"] = "devsec_demo=" + request.cookies["devsec_demo"]
        origin = request.headers.get("origin")
        if origin:
            headers["origin"] = config["demo_url"] if origin == config["client_url"] else origin
        url = request.scope["raw_path"].decode("ascii")
        if request.url.query:
            url += "?" + request.url.query
        try:
            answer = await run_in_threadpool(send, request.method, url, headers, await request.body())
        except httpx.HTTPError:
            return Response("Application de test injoignable.", 502, media_type="text/plain; charset=utf-8")
        response = Response(answer.content, answer.status_code,
                            {name: answer.headers[name] for name in RETURNED if name in answer.headers})
        for cookie in answer.headers.get_list("set-cookie"):
            response.headers.append("set-cookie", cookie)
        return response

    return app
