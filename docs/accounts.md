# Módulo `apps/accounts`

Responsável por identidade, autenticação baseada em sessão + CSRF, políticas de senha OWASP, rate limiting/lockout atômico em Valkey, autorização administrativa (`Role.ADMIN`) e eventos estruturados de segurança.

## Estrutura de Arquivos

| Arquivo | Responsabilidade |
| :--- | :--- |
| `apps/accounts/apps.py` | `AccountsConfig` com `name = "apps.accounts"` e `label = "accounts"` (preserva `AUTH_USER_MODEL = "accounts.User"` e migrações). |
| `apps/accounts/models.py` | `User(AbstractBaseUser, PermissionsMixin)` com UUID PK, e-mail único normalizado, `Role` (`user`/`admin`), `session_version` e `bump_session_version()`. |
| `apps/accounts/domain.py` | Regras puras sem I/O: `normalize_email`, `validate_password_policy` (12 chars mín., 128 bytes UTF-8 máx.), `hash_identifier` (SHA-256), `evaluate_rate_limit` e `evaluate_lockout`. |
| `apps/accounts/validators.py` | `Utf8ByteLengthPasswordValidator` plugado em `AUTH_PASSWORD_VALIDATORS` para bloquear DoS de CPU no Argon2id. |
| `apps/accounts/ratelimit.py` | Script Lua atômico (`INCR`/`EXPIRE`) no Valkey, extração segura de IP (`TRUST_PROXY_HEADERS`), rate limiting e lockout temporário. |
| `apps/accounts/auth.py` | `SessionVersionAuth(csrf=True)`, `admin_session_auth` e `current_user` (OWASP API5 BFLA). |
| `apps/accounts/services.py` | Casos de uso em funções simples: `register_user`, `login_user`, `logout_user`, `logout_all_sessions`, `change_password` e `list_users`. |
| `apps/accounts/api.py` | Routers `csrf_router`, `auth_router` e `admin_router` com schemas `ConfigDict(extra="forbid")` e paginação limitada (`1..100`). |

## Endpoints

| Método e Rota | Auth | Comportamento |
| :--- | :--- | :--- |
| `GET /api/v1/csrf` | Público | Emite/retorna token CSRF (`csrftoken`). |
| `POST /api/v1/auth/register` | Público | Pré-hash Argon2id anti-timing, cria usuário e retorna sempre `202 Accepted` (anti-enumeração). |
| `POST /api/v1/auth/login` | Público | Rate limit por IP e `(IP + email_hash)`, lockout, `authenticate()`, `cycle_key()` e vincula `session_version`. |
| `POST /api/v1/auth/logout` | Sessão + CSRF | Revoga apenas a sessão atual (`logout()`). |
| `POST /api/v1/auth/logout-all` | Sessão + CSRF | Incrementa `User.session_version` atomicamente e encerra a sessão atual. |
| `POST /api/v1/auth/password` | Sessão + CSRF | Rate limit por `(user_id + IP)`, valida senha atual, atualiza hash + `session_version` e rotaciona sessão corrente. |
| `GET /api/v1/auth/me` | Sessão + CSRF | Retorna o usuário autenticado sem expor hash de senha. |
| `GET /api/v1/admin/users` | Sessão + CSRF + `ADMIN` | Lista usuários paginados (`limit=1..100`, `offset>=0`). |

## Controles OWASP

- **Argon2id + Limite 12–128 bytes UTF-8:** evita DoS de CPU antes do hashing (`MAX_PASSWORD_BYTES = 128`).
- **Sessão em Valkey + `session_version`:** cookies `HttpOnly`, `SameSite=Lax`, `Secure` fora de `development`, rotação de chave no login/troca de senha e revogação global imediata.
- **Anti-Enumeração:** `POST /register` executa `make_password()` antes do `INSERT` e retorna `202` uniforme; `POST /login` retorna sempre `"Invalid credentials."`.
- **Rate Limit & Lockout:** janela fixa atômica em Valkey (`429` + `Retry-After`) e bloqueio temporário após falhas consecutivas (`AUTH_LOCKOUT_THRESHOLD`).
- **`Cache-Control: no-store`:** aplicado por `AuthNoStoreMiddleware` em todas as respostas `/api/v1/auth*`.

## Decisões, Ordem de Barreiras e Trade-offs

| Operação | Ordem das Barreiras | Efeitos (PostgreSQL & Valkey) | Decisão & Trade-off |
| :--- | :--- | :--- | :--- |
| **`POST /register`** | Ninja `extra="forbid"` → rate limit IP → `normalize_email` + `AUTH_PASSWORD_VALIDATORS` → `make_password` (`Argon2id`) → `INSERT` tratando `IntegrityError`. | Valkey incrementa `auth:rl:register:{client_ip}`. Postgres insere `User` (`session_version=1`) apenas se email único. | Pré-calcular `Argon2id` e retornar sempre `202` impede enumeração por status/timing; o custo de CPU em duplicações repetidas é absorvido pelo rate limit por IP. |
| **`POST /login`** | Rate limit IP → `(IP + email_hash)` → lockout (`auth:lock:{email_hash}`) → `authenticate()` (com dummy verify nativo do Django) → `login()` + `cycle_key()` + limpa falhas. | Postgres lê `User` (e rehash automático se preciso). Valkey atualiza `auth:rl:login:*`, `auth:fail:*`/`auth:lock:*` e cria sessão via `SESSION_ENGINE = cache`. | Lockout no Valkey evita escrita concorrente no Postgres em ataques de força bruta; `cycle_key()` evita session fixation. Restart do Valkey limpa lockouts efêmeros. |
| **`SessionVersionAuth` (CSRF + Sessão)** | `SessionVersionAuth(csrf=True)` → valida cookie + header CSRF → checa `user.is_active` → compara `request.session["session_version"] == user.session_version`. | Valkey via `RedisCache` lê a sessão; Postgres já fornece `user` pela autenticação de sessão (ou `flush()` na sessão se versão defasada). | Carregar `session_version` na sessão e invalidar em mismatch garante revogação global O(1) sem varrer chaves no Valkey, ao custo do lookup padrão de usuário do `AuthenticationMiddleware`. |
| **`POST /logout-all` & `/password`** | `SessionVersionAuth(csrf=True)` → (em `/password`: rate limit `auth:rl:pwd:{user.id}:{client_ip}`, `check_password`, validadores) → `bump_session_version()` atômico → `logout()` ou `cycle_key()`. | Postgres incrementa `session_version = F("session_version") + 1` (e `save()` de senha em `/password`). Valkey remove ou rotaciona a chave de sessão. | Em `/password`, rotacionar a sessão (`cycle_key()` + novo CSRF) mantém o usuário logado no dispositivo atual enquanto derruba sessões antigas. |

### Sobre `RedisCache` nativo, Lua no Valkey e Django 6.0 `django.tasks`

- **`RedisCache` vs. `redis.Redis` + Lua:** o template usa a interface nativa `django.core.cache.backends.redis.RedisCache` para **sessões** (`SESSION_ENGINE = "django.contrib.sessions.backends.cache"`). Porém, `BaseCache`/`RedisCache` expõe apenas `get`/`set`/`incr`/`delete` e **não** oferece `.eval()` nem leitura atômica de `{current, ttl}` (usar `cache.incr()` exigiria `add()` + `expire()` separados, abrindo race condition e round-trips extras, ou dependeria de atributo privado `cache._cache`). Por isso `apps/accounts/ratelimit.py` usa `redis.Redis` diretamente para o script Lua atômico.
- **Django 5.2 LTS vs. Django 6.0 `django.tasks`:** o projeto fixa `django>=5.2,<6.0` (LTS) e mantém barreiras de autenticação (`rate_limit`, `lockout`, sessão) **síncronas na borda da requisição** — executá-las em worker assíncrono quebraria a contenção imediata (`429`/`401`). Caso o projeto evolua para Django 6.0+ e adicione disparo real de e-mails de verificação em `/register`, `django.tasks` enfileirado via `transaction.on_commit(...)` é o encaixe natural para o trabalho pós-commit.

## Logs Estruturados e Sanitização de Erros

Todos os eventos críticos emitem JSON via `config.logging.JsonFormatter` com `request_id` propagado pelo `RequestLoggingMiddleware`, usando apenas `user_id` e `email_hash` — **nunca** senhas em texto claro ou tokens de sessão:

- `auth.register.accepted` (`user_id`, `email_hash`, `duplicate`)
- `auth.login.succeeded` (`user_id`, `email_hash`)
- `auth.login.failed` (`email_hash`, `reason`)
- `auth.login.locked` (`email_hash`, `retry_after`, `failures`)
- `auth.rate_limited` (`rate_limit_key`, `limit`, `retry_after`)
- `auth.session_stale` (`user_id`)
- `auth.logout` / `auth.logout_all` (`user_id`, `session_version`)
- `auth.password_changed` / `auth.password_change_failed` / `auth.password_validation_failed`
- `authz.admin_forbidden` (`user_id`, `role`)
- `auth.csrf_failed` (`reason` interno registrado em `WARNING`; cliente recebe `403` `"CSRF verification failed."`)

Erros internos (`DomainError.internal_message`, `exc.messages`, chaves `auth:rl:*`, `session_version`, falhas de CSRF) são registrados exclusivamente nos logs do servidor (`WARNING`/`ERROR`). O cliente recebe sempre envelope **RFC 7807** (`application/problem+json`) com `public_detail` sanitizado.
