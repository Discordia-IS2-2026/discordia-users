import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field, field_validator, model_validator

from app.schemas.users import PublicUserResponse

# Como ve el usuario actual la relacion con otro:
# - none: nada (o se rechazo / cancelo / elimino)
# - outgoing: le mande una solicitud y no respondio
# - incoming: me mando una solicitud y no respondi
# - friends: somos amigos
RelationshipStatus = Literal["none", "outgoing", "incoming", "friends"]


class FriendRequestCreate(BaseModel):
    """Solicitud por nombre de usuario exacto (sin distinguir mayusculas) o por id.

    El id lo usan los botones de perfil, miembros y DM (ya conocen al usuario);
    el nombre, el formulario "Agregar amigo". Hay que mandar exactamente uno.
    """

    username: str | None = Field(default=None, min_length=1, max_length=255)
    user_id: uuid.UUID | None = None

    @field_validator("username")
    @classmethod
    def _strip_username(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip()
        if not value:
            raise ValueError("El nombre de usuario no puede estar vacío")
        return value

    @model_validator(mode="after")
    def _exactly_one_target(self):
        if (self.username is None) == (self.user_id is None):
            raise ValueError("Indicá el nombre de usuario o el id, uno de los dos")
        return self


class FriendEntry(BaseModel):
    user: PublicUserResponse
    # friends: cuando se acepto. incoming/outgoing: cuando se mando la solicitud.
    since: datetime


class FriendsResponse(BaseModel):
    friends: list[FriendEntry]
    incoming: list[FriendEntry]
    outgoing: list[FriendEntry]


class RelationshipResponse(BaseModel):
    user_id: uuid.UUID
    status: RelationshipStatus


class FriendRequestResult(BaseModel):
    user: PublicUserResponse
    # outgoing: quedo pendiente. friends: el otro ya me habia mandado una y se acepto.
    status: Literal["outgoing", "friends"]


class FriendInviteResponse(BaseModel):
    """Mi link de invitacion. El cliente arma la URL: {origen}/friend-invite/{code}."""

    code: str
    expires_at: datetime


class FriendInvitePreview(BaseModel):
    """Lo que ve quien abre un link: de quien es y que relacion tiene con esa persona.

    status es la relacion desde el punto de vista de quien abre el link; "self"
    si abre su propio link (el cliente no muestra el boton de aceptar).
    """

    inviter: PublicUserResponse
    expires_at: datetime
    status: Literal["none", "outgoing", "incoming", "friends", "self"]
