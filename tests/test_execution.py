import os
import requests

from skiptrace.adapters import ADAPTERS
from skiptrace.docker_runner import run_docker_adapter
from skiptrace.models import IdentifierType, SearchQuery, Status
from skiptrace import orchestrator
from skiptrace.orchestrator import run_batch, run_search
from skiptrace.redaction import redact


class Container:
    def __init__(self, code=0, logs=b"https://example.com/user\n", timeout=False):
        self.code = code
        self.output = logs
        self.timeout = timeout
        self.killed = False
        self.removed = False

    def wait(self, timeout):
        if self.timeout:
            raise requests.exceptions.ReadTimeout()
        return {"StatusCode": self.code}

    def logs(self, **kwargs):
        return self.output

    def kill(self):
        self.killed = True

    def remove(self, force):
        self.removed = True


class Containers:
    def __init__(self, container):
        self.container = container
        self.kwargs = {}

    def run(self, *args, **kwargs):
        self.kwargs = kwargs
        return self.container


class DockerClient:
    def __init__(self, container):
        self.containers = Containers(container)


def test_docker_success_and_security():
    container = Container()
    client = DockerClient(container)
    result = run_docker_adapter(ADAPTERS["sherlock"], "user", 10, client)
    assert result.status == Status.SUCCESS
    assert result.public_findings
    assert client.containers.kwargs["cap_drop"] == ["ALL"]
    assert client.containers.kwargs["read_only"] is True
    assert container.removed


def test_docker_timeout_kills_and_cleans_up():
    container = Container(timeout=True)
    result = run_docker_adapter(ADAPTERS["sherlock"], "user", 1, DockerClient(container))
    assert result.status == Status.TIMEOUT
    assert container.killed and container.removed


def test_missing_environment_skip_and_failure_isolation():
    report = run_search(
        IdentifierType.EMAIL, "test@example.com", [ADAPTERS["hibp"]], {}, 1, 1, show_progress=False
    )
    assert report.results[0].status == Status.SKIPPED_MISSING_ENV
    assert report.results[0].missing_env == ["HIBP_API_KEY"]


def test_missing_environment_skips_only_unconfigured_adapter():
    class Response:
        status_code = 200

        def json(self):
            return {"Answer": [{"data": "93.184.216.34"}]}

    class Session:
        def get(self, *args, **kwargs):
            return Response()

    report = run_search(
        IdentifierType.DOMAIN, "example.com", [ADAPTERS["hibp"], ADAPTERS["google-dns"]],
        {}, 2, 10, http_session=Session(), show_progress=False,
    )
    statuses = {result.adapter: result.status for result in report.results}
    assert statuses == {"google-dns": Status.SUCCESS, "hibp": Status.SKIPPED_MISSING_ENV}


def test_secret_redaction():
    assert redact("failed with super-secret", ["super-secret"]) == "failed with [REDACTED]"


def test_batch_contains_each_query_and_adapter_result():
    client = DockerClient(Container())
    batch = run_batch(
        [
            (SearchQuery(IdentifierType.USERNAME, "alice"), [ADAPTERS["sherlock"]]),
            (SearchQuery(IdentifierType.USERNAME, "bob"), [ADAPTERS["sherlock"]]),
        ],
        {}, 2, 10, docker_client=client, show_progress=False,
    )
    assert [search.value for search in batch.searches] == ["alice", "bob"]
    assert all(search.results[0].status == Status.SUCCESS for search in batch.searches)


def test_batch_progress_has_one_distinct_label_per_query_adapter(monkeypatch):
    labels = []

    class Progress:
        def __init__(self, disable=False):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def add_task(self, description, total=None):
            labels.append(description)
            return description

        def update(self, task, **kwargs):
            pass

    monkeypatch.setattr(orchestrator, "Progress", Progress)
    run_batch(
        [
            (SearchQuery(IdentifierType.EMAIL, "one@example.com"), [ADAPTERS["hibp"]]),
            (SearchQuery(IdentifierType.EMAIL, "two@example.com"), [ADAPTERS["hibp"]]),
        ],
        {}, 2, 10, show_progress=True,
    )
    assert labels == ["email:one@example.com / hibp", "email:two@example.com / hibp"]
