from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from rich.progress import Progress

from .docker_runner import run_docker_adapter
from .models import Adapter, AdapterResult, BatchReport, ExecutionKind, IdentifierType, SearchQuery, SearchReport, Status
from .redaction import redact


def run_search(
    identifier_type: IdentifierType,
    value: str,
    adapters: List[Adapter],
    env: Dict[str, str],
    concurrency: int,
    timeout: int,
    docker_client=None,
    http_session=None,
    show_progress: bool = True,
) -> SearchReport:
    batch = run_batch(
        [(SearchQuery(identifier_type, value), adapters)], env, concurrency, timeout,
        docker_client, http_session, show_progress,
    )
    return batch.searches[0]


def run_batch(
    query_adapters: Sequence[Tuple[SearchQuery, List[Adapter]]],
    env: Dict[str, str],
    concurrency: int,
    timeout: int,
    docker_client=None,
    http_session=None,
    show_progress: bool = True,
    started_at: Optional[datetime] = None,
) -> BatchReport:
    started_at = started_at or datetime.now(timezone.utc)
    results_by_query: List[List[AdapterResult]] = [[] for _ in query_adapters]
    runnable = []
    skipped_tasks = []
    for index, (query, adapters) in enumerate(query_adapters):
        for adapter in adapters:
            missing = [name for name in adapter.required_env if not env.get(name)]
            if missing:
                results_by_query[index].append(
                    AdapterResult(adapter.name, Status.SKIPPED_MISSING_ENV, missing_env=missing)
                )
                skipped_tasks.append((index, query, adapter))
            else:
                runnable.append((index, query, adapter))

    secrets = [value for key, value in env.items() if key.endswith(("_KEY", "_TOKEN", "_SECRET", "_PASSWORD"))]
    with Progress(disable=not show_progress) as progress:
        tasks = {
            (index, adapter.name): progress.add_task(
                "{}:{} / {}".format(query.identifier_type.value, query.value, adapter.name), total=None
            )
            for index, query, adapter in runnable + skipped_tasks
        }
        for index, _, adapter in skipped_tasks:
            progress.update(tasks[(index, adapter.name)], completed=1, total=1)
        with ThreadPoolExecutor(max_workers=concurrency) as pool:
            future_map = {
                pool.submit(
                    _run_one, adapter, query.identifier_type, query.value, env, timeout, docker_client, http_session
                ): (index, adapter)
                for index, query, adapter in runnable
            }
            for future in as_completed(future_map):
                index, adapter = future_map[future]
                try:
                    result = future.result()
                except Exception as exc:
                    result = AdapterResult(adapter.name, Status.ERROR, errors=[str(exc)])
                _redact_result(result, secrets)
                results_by_query[index].append(result)
                progress.update(tasks[(index, adapter.name)], completed=1, total=1)

    searches = []
    for (query, adapters), results in zip(query_adapters, results_by_query):
        results.sort(key=lambda item: item.adapter)
        searches.append(SearchReport(
            query.identifier_type, query.value, True, len(adapters), results,
            metadata={"searched_at": started_at.isoformat()},
        ))
    return BatchReport(started_at, True, searches)


def _run_one(adapter, identifier_type, value, env, timeout, docker_client, http_session):
    if adapter.execution_kind == ExecutionKind.DOCKER:
        return run_docker_adapter(adapter, value, timeout, docker_client)
    if adapter.http_runner is None:
        raise ValueError("HTTP adapter {} has no runner".format(adapter.name))
    return adapter.http_runner(value, identifier_type.value, env, timeout, http_session)


def _redact_result(result: AdapterResult, secrets: Iterable[str]) -> None:
    result.raw_output = redact(result.raw_output, secrets)
    result.errors = [redact(value, secrets) for value in result.errors]
    result.warnings = [redact(value, secrets) for value in result.warnings]
