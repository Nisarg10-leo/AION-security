"""FastAPI surface for the auditable three-phase VERITAS walkthrough."""

from contextlib import asynccontextmanager
from functools import lru_cache

from fastapi import FastAPI, Query, Request
from fastapi.responses import FileResponse, JSONResponse
from starlette.middleware.trustedhost import TrustedHostMiddleware

from graph.load_neo4j import view
from ontology import conforms, inventory_graph
from phase1.ingest_repo import ROOT
from phase1.scan_sbom import scan
from phase2.gemini_proposer import gate_demo
from phase3.chain_evaluator import patch_reviews
from phase3.counterfactual_engine import mitigation
from phase3.prevent_engine import lifecycle
from phase3.veritas_engine import evaluate_change, initial_decisions
from unified.service import Application

runtime = Application()
FRONTEND = ROOT / "app"


@lru_cache(maxsize=1)
def report():
    observed = scan()
    if not conforms(inventory_graph(observed)):
        raise RuntimeError("Pinned inventory failed application SHACL validation")
    return observed


@asynccontextmanager
async def lifespan(_app):
    report()
    _ = runtime.runtime
    yield


app = FastAPI(title="AION VERITAS", version="three-phase.1", lifespan=lifespan)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1"])


@app.middleware("http")
async def local_actions(request: Request, call_next):
    origin = request.headers.get("origin")
    if (
        request.method == "POST"
        and origin
        and origin != f"http://{request.headers.get('host')}"
    ):
        return JSONResponse({"error": "FORBIDDEN_ORIGIN"}, status_code=403)
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Cache-Control"] = "no-store"
    response.headers["Content-Security-Policy"] = (
        "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
        "img-src 'self'; frame-ancestors 'none'; base-uri 'none'"
    )
    return response


@app.get("/", include_in_schema=False)
@app.get("/index.html", include_in_schema=False)
def index():
    return FileResponse(FRONTEND / "index.html", media_type="text/html")


@app.get("/assets/{name}", include_in_schema=False)
def assets(name: str):
    types = {"style.css": "text/css", "veritas.js": "text/javascript"}
    if name not in types:
        return JSONResponse({"error": "NOT_FOUND"}, status_code=404)
    return FileResponse(FRONTEND / name, media_type=types[name])


@app.get("/api/phase1")
def phase1():
    observed = report()
    return {**observed, "shape_status": "CONFORMS", "graph": view(observed)}


@app.post("/api/phase2/review")
def phase2():
    return {
        "kind": "DEFENSIVE_PROPOSAL_QUEUE",
        "results": gate_demo(report(), online=True),
    }


@app.get("/api/phase3/initial")
def initial():
    return {
        "state": "T1",
        "decisions": initial_decisions(runtime.runtime),
        "kind": "SYNTHETIC_CONTROL_EVIDENCE_SCENARIO",
    }


@app.post("/api/phase3/control-test")
def control_test():
    return evaluate_change(runtime.runtime)


@app.get("/api/phase3/guardrails")
def guardrails():
    return lifecycle(runtime.runtime)


@app.get("/api/phase3/mitigation")
def options(max_downtime_min: int = Query(default=30, ge=0, le=240)):
    return mitigation(runtime, max_downtime_min)


@app.get("/api/phase3/patch-review")
def shared_advisory_review():
    return patch_reviews(report()["advisories"])
