# Django OWASP Auth Template

Template enxuto de autenticação e autorização no padrão **OWASP** construído com **Django 5.2 + Django Ninja + PostgreSQL 17 + Valkey 8**, criado como referência prática da skill [`lean-python-architect`](https://github.com/Rafaelp122/lean-python-architect) em modo **Escopo S (Django-First)**.

---

## Motivação e Contexto

Este repositório demonstra que **segurança OWASP rigorosa no Django não precisa reimplementar o framework**.

Em vez de construir camadas artificiais (`RepositoryPort`, `UnitOfWork` Protocol, `InMemoryRepository`, SQLAlchemy paralelo ao ORM ou um gerenciador manual de sessões em `sessions.py`), este template segue a escada de decisão da [`lean-python-architect`](https://github.com/Rafaelp122/lean-python-architect):

* **Baterias nativas primeiro:** usa `AbstractBaseUser`, `Argon2PasswordHasher`, `django.contrib.auth` (`authenticate`, `login`, `logout`, `update_session_auth_hash`), `django.contrib.sessions.backends.cache` sobre Valkey, `CsrfViewMiddleware`, `SecurityMiddleware` e `manage.py check --deploy`.
* **Preencher apenas as lacunas OWASP que o Django não traz prontas:** política de 12–128 bytes UTF-8 contra DoS de CPU no Argon2id, rate limiting atômico em script Lua no Valkey com `429` + `Retry-After`, lockout temporário após 5 falhas, revogação instantânea de todas as sessões via `session_version`, resposta `202 Accepted` anti-enumeração no cadastro, `Cache-Control: no-store` em `/api/v1/auth/*` e erros **RFC 7807** (`application/problem+json`) no Django Ninja.
* **Sem abstrações especulativas:** zero ports sobre ORM/Valkey; os testes de integração usam `Client(enforce_csrf_checks=True)` e `pytest-django` contra **PostgreSQL 17 e Valkey 8 reais**.

---

## O que o Django já entrega vs. Lacunas OWASP cobertas aqui

| Capacidade | Bateria Nativa do Django | Lacuna OWASP preenchida neste template |
| :--- | :--- | :--- |
| **Hash de senhas** | `Argon2PasswordHasher` + rehash automático no `authenticate()` | Validador `Utf8ByteLengthPasswordValidator` (12 chars mín., 128 bytes UTF-8 máx.) e pré-check anti-DoS antes do Argon2id |
| **Sessões e Fixação** | `django.contrib.sessions` (`cache` no Valkey) + `login()`/`cycle_key()` + `HttpOnly`/`SameSite=Lax`/`Secure` | `session_version` no `User` + `SessionVersionAuth` invalidando sessões antigas após `/logout-all` ou `/password` |
| **CSRF e Headers** | `CsrfViewMiddleware`, `SecurityMiddleware` (`nosniff`, `DENY`, `no-referrer`, HSTS) | `SessionAuth(csrf=True)` no Ninja + `AuthNoStoreMiddleware` (`Cache-Control: no-store` em `/api/v1/auth/*`) + `/api/v1/csrf` |
| **Anti-Enumeração** | `ModelBackend` já executa hash dummy no login inexistente | `POST /register` faz Argon2id antes do `INSERT` e retorna `202` uniforme; login retorna sempre `"Invalid credentials."` |
| **Rate Limit & Lockout** | *Não incluso nativamente* | Script Lua atômico (`INCR`/`EXPIRE`) no Valkey por IP, `(IP + hash do e-mail)` e `(user_id + IP)` + lockout após 5 falhas (`429` + `Retry-After`) |
| **BOLA/IDOR & BFLA** | `QuerySet` e permissões de usuário | `ItemQuerySet.for_owner(user)` (API1), `require_admin` (API5) e paginação limitada `1..100` (API4) |
| **Erros & Deploy** | `manage.py check --deploy` | Falha rápida fora de `development` (`SECRET_KEY >= 32` bytes, `COOKIE_SECURE=True`) + envelope **RFC 7807** (`application/problem+json`) |

---

## Estrutura do Projeto

```text
.
├── AGENTS.md                   # Governança enxuta (< 45 linhas)
├── pyproject.toml              # uv, ruff (DJ/S/B/SIM/UP/I/RUF), basedpyright, pytest-django
├── compose.yaml                # PostgreSQL 17 (5435) + Valkey 8 (6382)
├── manage.py
├── config/
│   ├── settings.py             # Argon2id, sessions em Valkey, CSRF/SecurityMiddleware, fail-fast
│   ├── errors.py               # DomainError -> RFC 7807 application/problem+json no NinjaAPI
│   ├── middleware.py           # Cache-Control: no-store em /api/v1/auth/*
│   └── urls.py                 # NinjaAPI (/api/v1/...) + Django Admin
├── accounts/
│   ├── models.py               # User(AbstractBaseUser, PermissionsMixin), Role, session_version
│   ├── domain.py               # Regras puras (e-mail, 12-128B UTF-8, SHA-256, rate-limit/lockout)
│   ├── validators.py           # AUTH_PASSWORD_VALIDATORS customizado (12-128 bytes UTF-8)
│   ├── ratelimit.py            # Script Lua atômico no Valkey + lockout + trust_proxy_headers
│   ├── auth.py                 # SessionVersionAuth(csrf=True) + require_admin
│   ├── services.py             # register, login, logout, logout_all, change_password, list_users
│   └── api.py                  # Endpoints /api/v1/auth/*, /api/v1/csrf e /api/v1/admin/users
├── items/
│   ├── models.py               # Item + ItemQuerySet.for_owner(user)
│   └── api.py                  # CRUD /api/v1/items com isolamento por titularidade e paginação
└── tests/
    ├── conftest.py             # Fixtures reais contra Postgres 17 + Valkey 8
    ├── test_auth_domain.py     # Testes unitários puros
    ├── test_auth_owasp.py      # Integração completa dos controles OWASP com CSRF ativo
    └── test_authz_idor.py      # Integração BOLA/IDOR, BFLA e paginação limitada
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
uv run ruff check .
uv run ruff format --check .
uv run basedpyright
uv run pytest -v

# Verificação de deploy do Django (produção)
DJANGO_ENV=production SECRET_KEY=prod-secret-key-at-least-50-characters-long-for-django \
  COOKIE_SECURE=true ALLOWED_HOSTS=example.com \
  uv run python manage.py check --deploy
```

### Servidor local
```bash
uv run python manage.py runserver
```

---

## Licença

MIT — veja [`LICENSE`](LICENSE).
