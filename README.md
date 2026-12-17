# JamHub — Мобильная социальная сеть для музыкантов, меломанов и организаторов событий

Автор: **Левитан Дмитрий Анатольевич**

## Архитектура проекта
- `backend/main.py` — серверная часть на **FastAPI** (REST API, JWT-аутентификация, загрузка фото профиля в `/uploads`, поиск и алгоритм подбора по музыкальному вкусу, личный мессенджер, события и избранное, SQLite/PostgreSQL).
- `frontend/index.html` — мобильный клиентский интерфейс (SPA) в фирменной янтарно-кремовой палитре JamHub.
- `docker-compose.yml` — оркестрация контейнеров (`db` PostgreSQL 16 + `backend` FastAPI + `frontend` Nginx).
- `capacitor.config.json` — конфигурация для сборки Android `.apk` через Capacitor.

## Быстрый запуск через Docker Compose
```bash
docker compose up --build -d
```
После запуска:
- Веб-приложение: `http://localhost:8080`
- Документация API (Swagger): `http://localhost:8000/docs`

## Локальный запуск без Docker
```bash
cd backend
pip install -r requirements.txt
uvicorn main:app --host 0.0.0.0 --port 8000
```
Откройте `http://localhost:8000` в браузере (демо-вход: `dmitry@jamhub.ru` / `jamhub123`).

## Сборка Android APK (для GitHub Releases и RuStore)
```bash
npm init -y
npm install @capacitor/core @capacitor/cli @capacitor/android
npx cap add android
npx cap sync
cd android && ./gradlew assembleRelease
```
Готовый файл будет в `android/app/build/outputs/apk/release/app-release.apk`.
