# Módulo `apps/items`

Recurso mínimo pertencente ao usuário autenticado para demonstrar isolamento estrito de titularidade (**OWASP API1 — BOLA/IDOR**) e paginação limitada (**OWASP API4**).

## Estrutura de Arquivos

| Arquivo | Responsabilidade |
| :--- | :--- |
| `apps/items/apps.py` | `ItemsConfig` com `name = "apps.items"` e `label = "items"` (preserva migrações e tabela `items_item`). |
| `apps/items/models.py` | `Item` (UUID PK, `owner` FK para `AUTH_USER_MODEL`, `title`, `created_at`), `ItemQuerySet.for_owner(user)` e `ItemManager`. |
| `apps/items/admin.py` | Registro administrativo com `list_select_related = ("owner",)`. |
| `apps/items/api.py` | `items_router` protegido por `session_auth` (`SessionVersionAuth(csrf=True)`) com criação, listagem, leitura e remoção isoladas por dono. |

## Endpoints (`/api/v1/items`)

| Método e Rota | Auth | Comportamento |
| :--- | :--- | :--- |
| `POST /api/v1/items` | Sessão + CSRF | Valida `title` (`1..200` caracteres após `.strip()`) e cria item vinculado a `current_user(request)`. |
| `GET /api/v1/items` | Sessão + CSRF | Lista apenas `Item.objects.for_owner(user)` com paginação limitada (`limit` `1..100`, `offset >= 0`). |
| `GET /api/v1/items/{item_id}` | Sessão + CSRF | Busca via `_get_owned_item(request, item_id)`; retorna `404` se inexistente ou pertencente a outro usuário. |
| `DELETE /api/v1/items/{item_id}` | Sessão + CSRF | Remove o item apenas se pertencer ao chamador; caso contrário retorna `404`. |

## Isolamento Anti-IDOR, Logs e Erros

- Toda consulta por ID utiliza obrigatoriamente `Item.objects.for_owner(user).filter(id=item_id).first()` — nunca busca global seguida de `if item.owner != user`.
- Quando um item não existe ou pertence a outro usuário, `_get_owned_item` registra `authz.idor_not_found` (`WARNING`) com `user_id` e `item_id`, e levanta `NotFoundError`.
- `config.errors.register_exception_handlers` registra `exc.internal_message` (`Item <id> not found for owner <user_id>.`) nos logs internos e devolve ao cliente apenas `404` RFC 7807 (`{"detail": "Resource not found."}`), impedindo enumeração de IDs entre contas.
- Payloads inválidos (`title` vazio ou > 200 chars via `@field_validator`, ou campos extras com `extra="forbid"`) retornam `422` `application/problem+json` sanitizado enquanto os detalhes técnicos permanecem apenas nos logs estruturados.

## Decisões e Trade-offs

- **`ItemQuerySet.for_owner(user)` vs check pós-busca:** centralizar o filtro `owner=user` no `QuerySet` torna o isolamento Anti-IDOR estrutural em qualquer consulta ou exclusão (`DELETE` também escopado); devolver `404` uniforme no lugar de `403` impede descoberta de IDs válidos de terceiros, usando o evento `authz.idor_not_found` para observabilidade interna.
- **Paginação `limit`/`offset` limitada (`1..100`):** protege contra dump ilimitado (OWASP API4) sem complexidade de cursores; se um único usuário acumular grande volume de registros, o caminho evolutivo é keyset pagination por `(-created_at, -id)`.
