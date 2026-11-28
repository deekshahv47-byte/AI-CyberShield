from flask import Flask
from app.database import initialize_database

def create_app():
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY="change-this-before-public-deployment",
        MAX_CONTENT_LENGTH=10 * 1024 * 1024,
        JSON_SORT_KEYS=False,
    )
    initialize_database()
    from app.routes import main
    app.register_blueprint(main)
    return app
