import strawberry
from typing import Optional

from app.schemas import SUserAuth, SUserRegister, SUserResponse, SUserUpdate


@strawberry.experimental.pydantic.type(model=SUserResponse, name='User')
class UserType:
    id: strawberry.auto
    username: strawberry.auto
    email: strawberry.auto
    is_active: strawberry.auto


@strawberry.experimental.pydantic.input(model=SUserRegister, name='UserRegisterInput')
class UserRegisterInput:
    username: strawberry.auto
    email: strawberry.auto
    password: strawberry.auto


@strawberry.experimental.pydantic.input(model=SUserUpdate, name='UserUpdateInput')
class UserUpdateInput:
    username: strawberry.auto
    email: strawberry.auto
    password: strawberry.auto


