"""Strawberry on FastAPI, with its defaults (GraphiQL on, queries over GET)."""
from typing import List, Optional

import strawberry
from fastapi import FastAPI
from strawberry.fastapi import GraphQLRouter

USERS = [{"id": "1", "name": "Alice", "email": "alice@example.com"}, {"id": "2", "name": "Bob", "email": "bob@example.com"}]


@strawberry.type
class User:
    id: strawberry.ID
    name: Optional[str]
    email: Optional[str]


@strawberry.type
class Query:
    @strawberry.field
    def user(self, id: strawberry.ID) -> Optional[User]:
        return next((User(**u) for u in USERS if u["id"] == id), None)

    @strawberry.field
    def users(self) -> List[User]:
        return [User(**u) for u in USERS]

    @strawberry.field
    def me(self) -> User:
        return User(**USERS[0])

    @strawberry.field
    def product(self, name: str) -> str:
        return f"No product named {name}"


@strawberry.type
class Mutation:
    @strawberry.mutation
    def update_email(self, email: str) -> User:
        return User(**{**USERS[0], "email": email})


app = FastAPI()
app.include_router(GraphQLRouter(strawberry.Schema(query=Query, mutation=Mutation)), prefix="/graphql")
