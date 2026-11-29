"""In-process run worker (ADR-001): one daemon thread polling Postgres for queued runs. Run
state is durable in the database; a crash loses only the run in progress, which the next start
marks failed (`worker_restarted`)."""

from __future__ import annotations

import logging
import threading

from app.config import Settings
from app.db import Database
from app.services import runs

log = logging.getLogger("cloudscope.worker")
POLL_SECONDS = 1.0


class RunWorker:
    def __init__(self, database: Database, settings: Settings) -> None:
        self._database = database
        self._secret = settings.secret_key.get_secret_value()
        self._aws_enabled = settings.aws_mode_enabled
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def begin(self) -> None:
        with self._database.session_factory() as db:
            orphans = runs.recover_orphans(db)
        if orphans:
            log.warning("marked orphaned runs failed", extra={"count": orphans})
        self._thread = threading.Thread(target=self._loop, name="run-worker", daemon=True)
        self._thread.start()

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                with self._database.session_factory() as db:
                    processed = runs.process_next(
                        db, secret_key=self._secret, aws_enabled=self._aws_enabled
                    )
            except Exception:
                log.exception("worker iteration failed")
                processed = None
            if processed is None:
                self._stop.wait(POLL_SECONDS)

    def halt(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5)
