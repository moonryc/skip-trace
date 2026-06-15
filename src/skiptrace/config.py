import os
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping, Optional

from dotenv import load_dotenv


@dataclass(frozen=True)
class Config:
    concurrency: int
    timeout: int
    output_dir: Path
    env: Mapping[str, str]


def load_config(
    concurrency: Optional[int] = None,
    timeout: Optional[int] = None,
    output_dir: Optional[Path] = None,
) -> Config:
    load_dotenv()
    env = dict(os.environ)
    resolved_concurrency = concurrency if concurrency is not None else int(env.get("SKIPTRACE_CONCURRENCY", "2"))
    resolved_timeout = timeout if timeout is not None else int(env.get("SKIPTRACE_TIMEOUT", "300"))
    resolved_output = output_dir if output_dir is not None else Path(env.get("SKIPTRACE_OUTPUT_DIR", "./results"))
    if resolved_concurrency < 1 or resolved_timeout < 1:
        raise ValueError("concurrency and timeout must be positive integers")
    return Config(resolved_concurrency, resolved_timeout, resolved_output, env)
