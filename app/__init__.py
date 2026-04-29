import os

from flask import Flask

from app.config import Config
from app.models.database import init_db
from app.routes import register_routes
from app.services.scheduler_service import SchedulerService


def create_app():
    app = Flask(__name__)
    app.config.from_object(Config)

    init_db(app.config["DATABASE_PATH"])
    register_routes(app)

    should_start_scheduler = os.environ.get("WERKZEUG_RUN_MAIN") == "true" or not app.debug
    if should_start_scheduler:
        scheduler = SchedulerService(app.config)
        scheduler.start()
        app.extensions["scheduler_service"] = scheduler

    return app
