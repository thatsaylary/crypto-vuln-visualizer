"""Точка входа FastAPI для визуализатора уязвимостей криптографических протоколов."""

import os
from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from fastapi.middleware.cors import CORSMiddleware

from app.api import routes

app = FastAPI(
    title="Crypto Vulnerability Visualizer",
    description=(
        "Интерактивный веб-сервис для наглядной демонстрации уязвимостей "
        "криптографических протоколов: RSA с малой экспонентой, "
        "Padding Oracle на AES-CBC, слабые ключи Diffie–Hellman."
    ),
    version="0.1.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(routes.router, prefix="/api")

# Статические файлы фронтенда (собираются Vite в ../backend/static)
_static_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "static")
_static_dir = os.path.abspath(_static_dir)

app.mount(
    "/",
    StaticFiles(directory=_static_dir, html=True),
    name="frontend",
)

if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=8000)
