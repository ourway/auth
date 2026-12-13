import importlib.machinery
import importlib.util
import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "deploy" / "build-venv"
DISTS = [("flask", "3.1.3"), ("jinja2", "2.4.1")]


def load():
    loader = importlib.machinery.SourceFileLoader("build_venv", str(SCRIPT))
    spec = importlib.util.spec_from_loader("build_venv", loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


@pytest.fixture
def osv_stub():
    replies = {}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers["Content-Length"])
            replies["query"] = json.loads(self.rfile.read(length))
            status, body = replies["answer"]
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(body).encode())

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    replies["url"] = f"http://127.0.0.1:{server.server_port}/v1/querybatch"
    yield replies
    server.shutdown()


def run_osv(module, url):
    module.OSV_URL = url
    try:
        module.osv(DISTS)
    except module.Stop as stop:
        return stop.code, str(stop)
    return 0, ""


def test_clean_answer_passes_and_queries_every_distribution(osv_stub):
    module = load()
    osv_stub["answer"] = (200, {"results": [{}, {}]})
    assert run_osv(module, osv_stub["url"]) == (0, "")
    sent = [(q["package"]["name"], q["package"]["ecosystem"], q["version"]) for q in osv_stub["query"]["queries"]]
    assert sent == [("flask", "PyPI", "3.1.3"), ("jinja2", "PyPI", "2.4.1")]


def test_an_advisory_refuses_the_release_for_good(osv_stub):
    module = load()
    osv_stub["answer"] = (200, {"results": [{}, {"vulns": [{"id": "GHSA-462w-v97r-4m45"}]}]})
    code, message = run_osv(module, osv_stub["url"])
    assert code == module.REFUSED == 2
    assert "jinja2==2.4.1: GHSA-462w-v97r-4m45" in message


@pytest.mark.parametrize("status", [500, 503, 429])
def test_osv_server_trouble_is_transient(osv_stub, status):
    module = load()
    osv_stub["answer"] = (status, {})
    assert run_osv(module, osv_stub["url"])[0] == module.TRANSIENT == 75


def test_a_malformed_query_refusal_is_not_retried(osv_stub):
    module = load()
    osv_stub["answer"] = (400, {"message": "bad"})
    assert run_osv(module, osv_stub["url"])[0] == module.REFUSED


def test_an_answer_missing_results_is_transient(osv_stub):
    module = load()
    osv_stub["answer"] = (200, {"results": [{}]})
    assert run_osv(module, osv_stub["url"])[0] == module.TRANSIENT


def test_unreachable_osv_is_transient():
    module = load()
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    assert run_osv(module, f"http://127.0.0.1:{port}/v1/querybatch")[0] == module.TRANSIENT


def test_usage_and_missing_root_are_refused(tmp_path):
    module = load()
    assert module.main([]) == module.REFUSED
    assert module.main([str(tmp_path / "absent")]) == module.REFUSED
