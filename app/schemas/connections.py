"""Contratos de las cuentas vinculadas (Spotify) y de los endpoints internos."""

from datetime import datetime
from typing import Literal
import uuid

from pydantic import BaseModel, ConfigDict, Field


class ConnectionResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    provider: str
    display_name: str | None
    show_activity: bool
    status: str
    connected_at: datetime


class ConnectionsResponse(BaseModel):
    """El cliente necesita saber si Spotify esta habilitado para mostrar/ocultar
    la tarjeta de conexion sin depender de un intento fallido."""

    spotify_enabled: bool
    connections: list[ConnectionResponse]


class AuthorizeUrlResponse(BaseModel):
    authorize_url: str


class UpdateConnectionRequest(BaseModel):
    show_activity: bool


class InternalTokenBatchRequest(BaseModel):
    user_ids: list[uuid.UUID] = Field(min_length=1, max_length=100)


class InternalTokenItem(BaseModel):
    user_id: uuid.UUID
    access_token: str | None
    expires_at: datetime | None
    status: Literal["active", "needs_reauth", "error", "missing"]
    show_activity: bool = True


class InternalTokenBatchResponse(BaseModel):
    tokens: list[InternalTokenItem]


class InternalRefreshRequest(BaseModel):
    user_id: uuid.UUID


class InternalStatusRequest(BaseModel):
    user_id: uuid.UUID
    status: Literal["active", "needs_reauth", "error"]
    error: str | None = Field(default=None, max_length=500)
