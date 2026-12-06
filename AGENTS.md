# AGENTS.md

## 1. Stack e Comandos
- Gerenciador de pacotes: `uv` (nunca `pip` global).
- Subir infra local: `docker compose up -d --wait && uv run python manage.py migrate`
- Checks: `uv run ruff check . && uv run ruff format --check . && uv run basedpyright && uv run pytest -v`
- Deploy check: `DJANGO_ENV=production SECRET_KEY=<50+_bytes> COOKIE_SECURE=true ALLOWED_HOSTS=example.com uv run python manage.py check --deploy`

## 2. Estrutura e Fronteiras (Escopo S — Django-First)
- Layout enxuto: `config/` (`settings.py`, `urls.py`, `errors.py`, `middleware.py`), `accounts/` (`models.py`, `domain.py`, `validators.py`, `ratelimit.py`, `auth.py`, `services.py`, `api.py`), `items/` (`models.py`, `api.py`), `tests/`.
- Use as baterias nativas do Django diretamente: ORM, `transaction.atomic()`, `django.contrib.auth`, `django.contrib.sessions` (`cache` no Valkey), `CsrfViewMiddleware` e `Argon2PasswordHasher`.
- Regras puras sem I/O ficam em `accounts/domain.py`; fluxos com múltiplos efeitos ficam como funções simples em `accounts/services.py` (sem classes `*Service` ou `composition.py`).
- Invariantes e filtros de propriedade ficam nos modelos/QuerySets (`ItemQuerySet.for_owner(user)`, `User.bump_session_version()`).

## 3. Regras Inegociáveis
- Proibido `RepositoryPort`, `TransactionManager` / `UnitOfWork` Protocol, `InMemoryRepository`, SQLAlchemy ou reimplementar `django.contrib.sessions` em `sessions.py`.
- `Protocol` / `Callable` apenas para APIs externas de terceiros; Postgres 17 e Valkey 8 são testados com containers reais e rollback.
- Validar entradas na borda (`Schema` do Django Ninja + `domain.py`), impor titularidade (`for_owner(user)` Anti-IDOR), verificar papel (`require_admin` Anti-BFLA) e lançar erros contextuais (`valor ofensivo + formato esperado`) traduzidos para RFC 7807.
- Nunca simular fluxos externos ou silenciar avisos de segurança do `manage.py check --deploy`.

## 4. Definição de Pronto
- `ruff check`, `ruff format --check`, `basedpyright`, `pytest -v` (contra Postgres + Valkey reais) e `manage.py check --deploy` passam com saída 0.
