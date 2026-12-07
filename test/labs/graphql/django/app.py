"""graphene-django 3 in a one-file Django project. /graphql is wrapped in
csrf_exempt, as graphene-django's documentation shows for API clients
(unless PROTECTED is set); /graphql/batch is the batching view."""
import os
import sys

import django
from django.conf import settings

settings.configure(
    DEBUG=False, ALLOWED_HOSTS=["*"], ROOT_URLCONF=__name__, SECRET_KEY="lab-" * 10,
    INSTALLED_APPS=["django.contrib.staticfiles", "graphene_django"],
    MIDDLEWARE=["django.middleware.csrf.CsrfViewMiddleware"],
    TEMPLATES=[{"BACKEND": "django.template.backends.django.DjangoTemplates", "APP_DIRS": True}],
    STATIC_URL="/static/",
)
django.setup()

import graphene  # noqa: E402
from django.urls import path  # noqa: E402
from django.views.decorators.csrf import csrf_exempt  # noqa: E402
from graphene_django.views import GraphQLView  # noqa: E402

USERS = [{"id": "1", "name": "Alice", "email": "alice@example.com"}, {"id": "2", "name": "Bob", "email": "bob@example.com"}]


class User(graphene.ObjectType):
    id = graphene.ID(required=True)
    name = graphene.String()
    email = graphene.String()


class Query(graphene.ObjectType):
    user = graphene.Field(User, id=graphene.ID(required=True))
    users = graphene.List(User)
    me = graphene.Field(User)
    product = graphene.String(name=graphene.String(required=True))

    def resolve_user(self, info, id):
        return next((User(**u) for u in USERS if u["id"] == id), None)

    def resolve_users(self, info):
        return [User(**u) for u in USERS]

    def resolve_me(self, info):
        return User(**USERS[0])

    def resolve_product(self, info, name):
        return f"No product named {name}"


class UpdateEmail(graphene.Mutation):
    class Arguments:
        email = graphene.String(required=True)

    Output = User

    def mutate(self, info, email):
        return User(**{**USERS[0], "email": email})


class Mutation(graphene.ObjectType):
    update_email = UpdateEmail.Field()


schema = graphene.Schema(query=Query, mutation=Mutation)
view = GraphQLView.as_view(graphiql=True, schema=schema)
urlpatterns = [
    # PROTECTED: /graphql keeps Django's CSRF middleware (the fix).
    path("graphql", view if os.environ.get("PROTECTED") else csrf_exempt(view)),
    path("graphql/batch", csrf_exempt(GraphQLView.as_view(batch=True, schema=schema))),
]

if __name__ == "__main__":
    from django.core.management import execute_from_command_line
    execute_from_command_line(sys.argv)
