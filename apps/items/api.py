from __future__ import annotations

import logging
from uuid import UUID

from django.http import HttpRequest
from ninja import P, QueryEx, Router, Schema, Status
from pydantic import ConfigDict, field_validator

from apps.accounts.auth import current_user, session_auth
from apps.items.models import Item
from config.errors import NotFoundError

logger = logging.getLogger(__name__)

_MAX_TITLE_CHARS = 200


class ItemCreateIn(Schema):
    model_config = ConfigDict(extra="forbid")

    title: str

    @field_validator("title")
    @classmethod
    def _validate_title(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned or len(cleaned) > _MAX_TITLE_CHARS:
            raise ValueError(f"Title must be 1..{_MAX_TITLE_CHARS} characters.")
        return cleaned


class ItemOut(Schema):
    id: UUID
    owner_id: UUID
    title: str


items_router = Router(tags=["items"], auth=session_auth)


def _get_owned_item(request: HttpRequest, item_id: UUID) -> Item:
    user = current_user(request)
    item = Item.objects.for_owner(user).filter(id=item_id).first()
    if item is None:
        logger.warning(
            "Item not found or access denied for owner",
            extra={
                "event": "authz.idor_not_found",
                "user_id": str(user.id),
                "item_id": str(item_id),
            },
        )
        raise NotFoundError(f"Item {item_id} not found for owner {user.id}.")
    return item


@items_router.post("", response={201: ItemOut})
def create_item(request: HttpRequest, payload: ItemCreateIn) -> Status[ItemOut]:
    user = current_user(request)
    item = Item.objects.create(owner=user, title=payload.title)
    return Status(201, ItemOut.model_validate(item))


@items_router.get("", response=list[ItemOut])
def list_items(
    request: HttpRequest,
    limit: QueryEx[int, P(ge=1, le=100)] = 20,
    offset: QueryEx[int, P(ge=0)] = 0,
) -> list[ItemOut]:
    user = current_user(request)
    items = Item.objects.for_owner(user).order_by("created_at")[offset : offset + limit]
    return [ItemOut.model_validate(item) for item in items]


@items_router.get("/{item_id}", response=ItemOut)
def retrieve_item(request: HttpRequest, item_id: UUID) -> ItemOut:
    item = _get_owned_item(request, item_id)
    return ItemOut.model_validate(item)


@items_router.delete("/{item_id}", response={204: None})
def delete_item(request: HttpRequest, item_id: UUID) -> Status[None]:
    item = _get_owned_item(request, item_id)
    item.delete()
    return Status(204, None)
