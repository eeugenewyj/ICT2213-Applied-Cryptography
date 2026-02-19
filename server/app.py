from flask import Flask
from .models import db
from .routes import register_routes
import os


def create_app():
    app = Flask(__name__)

    app.config["SQLALCHEMY_DATABASE_URI"] = os.environ.get("DATABASE_URL")
    app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY")
    app.config["JWT_SECRET_KEY"] = os.environ.get("SECRET_KEY")

    db.init_app(app)
    register_routes(app)

    with app.app_context():
        db.create_all()

    return app


app = create_app()

if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=5443,
        ssl_context=("/app/certs/cert.pem", "/app/certs/key.pem")
    )