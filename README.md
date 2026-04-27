# testTaskFW

Небольшой сервис аутентификации на Go, сделанный под тестовое: выдача пары `access/refresh` и безопасный `refresh`.

## Что внутри

- `GET /api/v1/token?guid=<GUID>` — выдает access/refresh.
- `POST /api/v1/refresh` — обновляет пару токенов.
- `GET /healthz` — проверка, что сервис жив.
- `GET /demoUi` — простая страница для ручной проверки API (помечена как `demoUi`).

## Как это устроено

- access — JWT с `HS512`, в базе не хранится;
- refresh — случайная строка в `base64url`, хранится только как `bcrypt` hash;
- access и refresh связаны через `sid`/`jti`;
- повторное использование старого refresh блокируется (получите `401`).

## Быстрый запуск

```bash
cp .env.example .env
docker compose up --build
```

После старта:
- API: `http://localhost:8080`
- Demo UI: `http://localhost:8080/demoUi`

## Примеры API-запросов

```bash
curl "http://localhost:8080/api/v1/token?guid=123e4567-e89b-12d3-a456-426614174000"
```

```bash
curl -X POST "http://localhost:8080/api/v1/refresh" \
  -H "Content-Type: application/json" \
  -d '{
    "access_token":"<ACCESS_TOKEN>",
    "refresh_token":"<REFRESH_TOKEN>"
  }'
```
