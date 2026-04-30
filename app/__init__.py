from flask import Flask

from app.models.storage import init_db


def create_app():
    app = Flask(__name__)
    app.config["SECRET_KEY"] = "dev-secret-key-change-me"
    app.config["DATABASE"] = "security_demo.db"

    with app.app_context():
        init_db()

    from app.controllers.routes import register_routes

    register_routes(app)
    return app


app = create_app()
