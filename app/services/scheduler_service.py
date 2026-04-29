import threading
import time

import schedule

from app.services.orchestrator_service import ScanOrchestrator


class SchedulerService:
    def __init__(self, config):
        self.config = config
        self.orchestrator = ScanOrchestrator(config)
        self.thread = None
        self.started = False

    def start(self):
        if self.started:
            return

        schedule.every(self.config["SCHEDULER_INTERVAL_HOURS"]).hours.do(self._safe_run)
        self.thread = threading.Thread(target=self._run_forever, daemon=True)
        self.thread.start()
        self.started = True

    def _run_forever(self):
        while True:
            schedule.run_pending()
            time.sleep(1)

    def _safe_run(self):
        try:
            self.orchestrator.run_full_scan()
        except Exception:
            return False
        return True
