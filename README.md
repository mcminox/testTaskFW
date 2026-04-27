# Test Task FW

Реализация тестового задания для Junior Backend (Go + JWT + MongoDB).

## Что реализовано

- `GET /api/v1/token?guid=<GUID>` — выдача пары `access` и `refresh`.
- `POST /api/v1/refresh` — ротация пары токенов по выданной связке.
- Access token:
  - JWT
  - алгоритм `HS512` (SHA-512)
  - не хранится в БД
- Refresh token:
  - генерируется как случайная строка
  - отправляется в формате `base64url`
  - хранится только в виде `bcrypt`-хеша
- Связка пары реализована через:
  - `sid` (идентификатор сессии) и `jti` внутри Access JWT
  - сравнение `access_jti` и `refresh_hash` в MongoDB
- Защита от повторного использования:
  - при refresh старые токены инвалидируются ротацией
  - при mismatch или попытке reuse сессия помечается как `revoked`

## Переменные окружения

Скопируйте `.env.example` в `.env` и при необходимости измените значения.

## Запуск через Docker

```bash
cp .env.example .env
docker compose up --build
```

Сервис будет доступен на `http://localhost:8080`.

## Примеры запросов

Выдать пару токенов:

```bash
curl "http://localhost:8080/api/v1/token?guid=123e4567-e89b-12d3-a456-426614174000"
```

Refresh пары:

```bash
curl -X POST "http://localhost:8080/api/v1/refresh" \
  -H "Content-Type: application/json" \
  -d '{
    "access_token":"<ACCESS_TOKEN>",
    "refresh_token":"<REFRESH_TOKEN>"
  }'
```

Healthcheck:

```bash
curl "http://localhost:8080/healthz"
```
