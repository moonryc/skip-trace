import time
from typing import Any, Optional

import docker
import requests

from .models import Adapter, AdapterResult, Status


def run_docker_adapter(adapter: Adapter, value: str, timeout: int, client: Optional[Any] = None) -> AdapterResult:
    started = time.monotonic()
    result = AdapterResult(adapter=adapter.name, status=Status.ERROR)
    container = None
    try:
        client = client or docker.from_env()
        container = client.containers.run(
            adapter.image,
            adapter.command_builder(value, timeout),
            detach=True,
            network_disabled=False,
            read_only=adapter.read_only,
            cap_drop=["ALL"],
            security_opt=["no-new-privileges:true"],
            mem_limit="512m",
            nano_cpus=1_000_000_000,
            pids_limit=256,
            tmpfs=adapter.tmpfs or None,
            environment={},
        )
        wait_result = container.wait(timeout=timeout)
        result.exit_code = int(wait_result.get("StatusCode", 1))
        raw = container.logs(stdout=True, stderr=True)
        result.raw_output = raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else str(raw)
        if result.exit_code == 0:
            result.status = Status.SUCCESS
            result.public_findings = adapter.parser(result.raw_output) if adapter.parser else []
        else:
            result.status = Status.FAILED
            result.errors.append("container exited with code {}".format(result.exit_code))
    except (requests.exceptions.ReadTimeout, requests.exceptions.Timeout):
        result.status = Status.TIMEOUT
        result.errors.append("adapter exceeded {} second timeout".format(timeout))
        if container is not None:
            try:
                container.kill()
            except Exception:
                pass
    except Exception as exc:
        result.status = Status.ERROR
        result.errors.append(str(exc))
    finally:
        if container is not None:
            try:
                container.remove(force=True)
            except Exception as exc:
                result.warnings.append("container cleanup failed: {}".format(exc))
        result.duration = time.monotonic() - started
    return result


def pull_images(adapters, client=None):
    client = client or docker.from_env()
    pulled = []
    for adapter in adapters:
        if adapter.image:
            client.images.pull(adapter.image)
            pulled.append(adapter.image)
    return pulled
