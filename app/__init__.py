"""Flask application factory for the Evidence-Centric Email Threat Investigation System."""

import os
from flask import Flask
from config import Config


def create_app():
    """Create and configure the Flask application."""
    base_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    app = Flask(
        __name__,
        template_folder=os.path.join(base_dir, "templates"),
        static_folder=os.path.join(base_dir, "static"),
    )
    app.config.from_object(Config)

    from app.routes import bp
    app.register_blueprint(bp)

    with app.app_context():
        try:
            from app.db import check_db_connection, ensure_indexes
            from app.seed import ensure_seeded

            ok, _ = check_db_connection()
            if ok:
                ensure_indexes()
                ensure_seeded(force=False)
        except Exception:
            pass

    return app
