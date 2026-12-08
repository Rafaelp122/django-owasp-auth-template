# Django OWASP Auth Template

Template enxuto de autenticação e autorização no padrão **OWASP** construído com **Django 5.2 + Django Ninja + PostgreSQL 17 + Valkey 8**, criado como referência prática da skill [`lean-python-architect`](https://github.com/Rafaelp122/lean-python-architect) em modo **Escopo S (Django-First)**.

---

## Motivação e Contexto

Este repositório demonstra que **segurança OWASP rigorosa no Django não precisa reimplementar o framework**.

Em vez de construir camadas artificiais (`RepositoryPort`, `UnitOfWork` Protocol, `InMemoryRepository`, SQLAlchemy paralelo ao ORM ou um gerenciador manual de sessões), este template segue a escada de decisão da [`lean-python-architect`](https://github.com/Rafaelp122/lean-python-architect):

* **Baterias nativas primeiro:** usa `AbstractBaseUser`, `Argon2PasswordHasher`, `django.contrib.auth` (`authenticate`, `login`, `logout`, `update_session_auth_hash`), `django.contrib.sessions.backends.cache` sobre Valkey, `CsrfViewMiddleware`, `SecurityMiddleware`, stdlib `logging` e `manage.py check --deploy`.
* **Preencher apenas as lacunas OWASP que o Django não traz prontas:** política de 12–128 bytes UTF-8 contra DoS de CPU no Argon2id, rate limiting atômico em script Lua no Valkey com `429` + `Retry-After`, lockout temporário após 5 falhas, revogação instantânea de todas as sessões via `session_version`, resposta `202 Accepted` anti-enumeração no cadastro, `Cache-Control: no-store` em `/api/v1/auth/*`, logs JSON estruturados com `request_id` + redação de segredos e erros **RFC 7807** (`application/problem+json`) sanitizados.
* **Sem abstrações especulativas:** zero ports sobre ORM/Valkey; os testes de integração usam `Client(enforce_csrf_checks=True)` e `pytest-django` contra **PostgreSQL 17 e Valkey 8 reais**.

---

## O que o Django já entrega vs. Lacunas OWASP cobertas aqui

| Capacidade | Bateria Nativa do Django | Lacuna OWASP preenchida neste template |
| :--- | :--- | :--- |
| **Hash de senhas** | `Argon2PasswordHasher` + rehash automático no `authenticate()` | Validador `Utf8ByteLengthPasswordValidator` (12 chars mín., 128 bytes UTF-8 máx.) e pré-check anti-DoS antes do Argon2id |
| **Sessões e Fixação** | `django.contrib.sessions` (`cache` no Valkey) + `login()`/`cycle_key()` + `HttpOnly`/`SameSite=Lax`/`Secure` | `session_version` no `User` + `SessionVersionAuth` invalidando sessões antigas após `/logout-all` ou `/password` |
| **CSRF e Headers** | `CsrfViewMiddleware`, `SecurityMiddleware` (`nosniff`, `DENY`, `no-referrer`, HSTS) | `NinjaAPI(..., auth=session_auth)` (*opt-out* via `auth=None` nos endpoints públicos), `CSRF_FAILURE_VIEW` RFC 7807 em `/api/*` + `AuthNoStoreMiddleware` (`Cache-Control: no-store` em `/api/v1/auth/*`) + `/api/v1/csrf` |
| **Anti-Enumeração** | `ModelBackend` já executa hash dummy no login inexistente | `POST /register` faz Argon2id antes do `INSERT` e retorna `202` uniforme; login retorna sempre `"Invalid credentials."` |
| **Rate Limit & Lockout** | *Não incluso nativamente* | Script Lua atômico (`INCR`/`EXPIRE`) no Valkey por IP, `(IP + hash do e-mail)` e `(user_id + IP)` + lockout após 5 falhas (`429` + `Retry-After`) |
| **BOLA/IDOR & BFLA** | `QuerySet` e permissões de usuário | `ItemQuerySet.for_owner(user)` (API1), `admin_session_auth` declarativo no router (API5) e paginação limitada `1..100` (API4) |
| **Observabilidade & Erros** | `LOGGING` stdlib + `manage.py check --deploy` | `JsonFormatter` com `request_id` (`ContextVar`), redação automática de segredos, eventos de segurança (`email_hash`/`user_id`), sanitização estrita de `4xx`/`5xx`/`CSRF` para **RFC 7807** (`application/problem+json`) e falha rápida fora de `development` |

---

## Logging Estruturado JSON e Sanitização de Erros

* **Logs JSON em `config/logging.py`:** `JsonFormatter` emite uma linha JSON por registro (`timestamp`, `level`, `logger`, `message`, `request_id` e campos `extra` seguros) usando apenas `logging`, `json` e `contextvars` da biblioteca padrão.
* **Redação automática:** qualquer chave em `extra` contendo `password`, `token`, `secret`, `cookie`, `authorization`, `csrf` ou `sessionid` (inclusive em dicts/listas aninhados) é mascarada com `"[REDACTED]"`. Eventos de segurança registram `user_id` e `email_hash`, nunca senhas ou tokens de sessão.
* **Correlação `X-Request-ID`:** `RequestLoggingMiddleware` valida/propaga `X-Request-ID` (ou gera UUID hex), vincula o `ContextVar` por requisição e registra `http.request.completed` (`method`, `path`, `status_code`, `duration_ms`).
* **Fronteira de erros RFC 7807 (`config/errors.py`):**
  * `DomainError` registra `exc.internal_message` em `WARNING` (4xx) ou `ERROR` (5xx) e retorna ao cliente somente `exc.public_detail`.
  * `HttpError` registra `exc.message` internamente e responde com frase HTTP segura (ou `"An unexpected error occurred."` para `>= 500` e `"You do not have permission to perform this action."` para `403`).
  * `ValidationError` registra `exc.errors` sanitizado em `WARNING` e devolve apenas `"Request validation failed."`.
  * `CSRF_FAILURE_VIEW = "config.errors.csrf_failure_view"` registra o `reason` interno e responde `403` `application/problem+json` com `"CSRF verification failed."`.

---

## Documentação dos Módulos

* [`docs/accounts.md`](docs/accounts.md) — Arquitetura, endpoints, controles OWASP, eventos de log e sanitização de erros de `apps/accounts/`.
* [`docs/items.md`](docs/items.md) — Isolamento Anti-IDOR (`ItemQuerySet.for_owner`), paginação limitada e tratamento de erros de `apps/items/`.

---

## Estrutura do Projeto

```text
.
├── AGENTS.md                   # Governança enxuta (<= 30 linhas)
├── pyproject.toml              # uv, ruff (DJ/S/B/SIM/UP/I/RUF), basedpyright, pytest-django
├── compose.yaml                # PostgreSQL 17 (5435) + Valkey 8 (6382)
├── manage.py
├── docs/
│   ├── accounts.md             # Documentação do módulo apps/accounts
│   └── items.md                # Documentação do módulo apps/items
├── config/
│   ├── settings/
│   │   ├── __init__.py
│   │   ├── base.py             # Baseline fail-closed (Argon2id, Valkey, LOGGING JSON, CSRF_FAILURE_VIEW)
│   │   ├── development.py      # Overrides locais (DEBUG=True, cookies HTTP locais)
│   │   ├── production.py       # Fail-fast (SECRET_KEY/ALLOWED_HOSTS), HTTPS estrito e HSTS
│   │   └── testing.py          # PostgreSQL + Valkey + Argon2id sem SSL redirect para pytest-django
│   ├── logging.py              # JsonFormatter, ContextVar request_id e redação de segredos
│   ├── errors.py               # DomainError / HttpError / CSRF -> RFC 7807 sanitizado
│   ├── middleware.py           # RequestLoggingMiddleware (X-Request-ID) + AuthNoStoreMiddleware
│   └── urls.py                 # NinjaAPI (/api/v1/...) + Django Admin
├── apps/
│   ├── __init__.py
│   ├── accounts/
│   │   ├── apps.py             # name="apps.accounts", label="accounts"
│   │   ├── models.py           # User(AbstractBaseUser, PermissionsMixin), Role, session_version
│   │   ├── domain.py           # Regras puras (e-mail, 12-128B UTF-8, SHA-256, rate-limit/lockout)
│   │   ├── validators.py       # AUTH_PASSWORD_VALIDATORS customizado (12-128 bytes UTF-8)
│   │   ├── ratelimit.py        # Script Lua atômico no Valkey + lockout + trust_proxy_headers
│   │   ├── auth.py             # SessionVersionAuth(csrf=True) + admin_session_auth
│   │   ├── services.py         # register, login, logout, logout_all, change_password, list_users
│   │   └── api.py              # Endpoints /api/v1/auth/*, /api/v1/csrf e /api/v1/admin/users
│   └── items/
│       ├── apps.py             # name="apps.items", label="items"
│       ├── models.py           # Item + ItemQuerySet.for_owner(user)
│       └── api.py              # CRUD /api/v1/items com isolamento por titularidade e paginação
└── tests/
    ├── conftest.py             # Fixtures reais contra Postgres 17 + Valkey 8
    ├── test_auth_domain.py     # Testes unitários puros
    ├── test_auth_owasp.py      # Integração completa dos controles OWASP com CSRF ativo
    ├── test_authz_idor.py      # Integração BOLA/IDOR, BFLA e paginação limitada
    └── test_logging_and_errors.py # Logs JSON, redação, X-Request-ID e sanitização RFC 7807
```

---

## Como Executar e Validar

### Pré-requisitos
* Python 3.12+
* [`uv`](https://github.com/astral-sh/uv)
* Docker e Docker Compose

### Setup local e testes
```bash
cp .env.example .env
docker compose up -d --wait
uv sync
uv run python manage.py migrate

# Qualidade, tipos e testes reais (Postgres + Valkey)
uv run python manage.py makemigrations --check --dry-run
uv run ruff check .
uv run ruff format --check .
uv run basedpyright
# Somente unitários em memória (zero Docker)
uv run pytest -m "not integration" -v
# Suíte completa (unitários + integração real em Postgres + Valkey)
uv run pytest -v

# Verificação de deploy do Django (produção)
SECRET_KEY=prod-secret-key-at-least-50-characters-long-for-django \
  COOKIE_SECURE=true ALLOWED_HOSTS=example.com \
  uv run python manage.py check --deploy --settings=config.settings.production
```

### Servidor local
```bash
uv run python manage.py runserver
```

---

## Licença

MIT — veja [`LICENSE`](LICENSE).
