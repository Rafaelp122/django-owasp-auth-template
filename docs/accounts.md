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
| `apps/accounts/auth.py` | `SessionVersionAuth(csrf=True)`, `current_user` e `require_admin` (OWASP API5 BFLA). |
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
