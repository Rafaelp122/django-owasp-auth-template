from __future__ import annotations

import uuid
from typing import TYPE_CHECKING

from django.conf import settings
from django.db import models

if TYPE_CHECKING:
    from apps.accounts.models import User


class ItemQuerySet(models.QuerySet["Item"]):
    """Scoped QuerySet enforcing Anti-IDOR owner isolation."""

    def for_owner(self, user: User) -> ItemQuerySet:
        return self.filter(owner=user)


class ItemManager(models.Manager["Item"]):
    """Manager exposing typed owner-scoped QuerySet methods."""

    def get_queryset(self) -> ItemQuerySet:
        return ItemQuerySet(self.model, using=self._db)

    def for_owner(self, user: User) -> ItemQuerySet:
        return self.get_queryset().for_owner(user)


class Item(models.Model):
    """Minimal user-owned resource demonstrating OWASP API1 (BOLA/IDOR) protection."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="items",
    )
    title = models.CharField(max_length=200)
    created_at = models.DateTimeField(auto_now_add=True)

    objects = ItemManager()

    class Meta:
        ordering = ("created_at",)

    def __str__(self) -> str:
        return self.title
