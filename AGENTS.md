# AGENTS.md

## 1. Stack e Comandos
- Gerenciador de pacotes: `uv` (nunca `pip` global).
- Subir infra local: `docker compose up -d --wait && uv run python manage.py migrate`
- Checks: `uv run ruff check . && uv run ruff format --check . && uv run basedpyright && uv run pytest -v` (unitários em memória: `uv run pytest -m "not integration"`)
- Deploy check: `SECRET_KEY=<50+_bytes> COOKIE_SECURE=true ALLOWED_HOSTS=example.com uv run python manage.py check --deploy --settings=config.settings.production`

## 2. Estrutura e Fronteiras (Escopo S — Django-First)
- Layout: `config/` (`settings/{__init__,base,development,production,testing}.py`, `urls.py`, `logging.py`, `errors.py`, `middleware.py`), `apps/accounts/` (`models.py`, `domain.py`, `validators.py`, `ratelimit.py`, `auth.py`, `services.py`, `api.py`), `apps/items/` (`models.py`, `api.py`), `docs/`, `tests/`.
- Apps em `apps/*` mantêm `label` curto (`"accounts"`, `"items"`) preservando `AUTH_USER_MODEL = "accounts.User"` e migrações.
- Use as baterias nativas do Django: ORM, `transaction.atomic()`, `django.contrib.auth`, `django.contrib.sessions` (`cache` no Valkey), `CsrfViewMiddleware`, `Argon2PasswordHasher` e stdlib `logging` JSON (`config/logging.py`).
- Regras puras em `apps/accounts/domain.py`; fluxos em `apps/accounts/services.py` (funções simples); titularidade/invariantes em `ItemQuerySet.for_owner(user)` e `User.bump_session_version()`.

## 3. Regras Inegociáveis
- Proibido `RepositoryPort`, `UnitOfWork` Protocol, `InMemoryRepository`, SQLAlchemy ou reimplementar `django.contrib.sessions`.
- Postgres 17 e Valkey 8 são testados com containers reais e rollback.
- Validar na borda (`Schema` + `domain.py`), manter auth + CSRF **opt-out** via `NinjaAPI(..., auth=session_auth)` na raiz, impor `for_owner(user)` (API1) e `admin_session_auth` (API5), logar contexto interno em JSON sem segredos e retornar RFC 7807 sanitizado em `/api/*` (incluindo `CSRF_FAILURE_VIEW`).
- Nunca silenciar avisos do `manage.py check --deploy`.

## 4. Definição de Pronto
- `makemigrations --check --dry-run`, `ruff check`, `ruff format --check`, `basedpyright`, `pytest -v` e `manage.py check --deploy` passam com saída 0.
