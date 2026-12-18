package apidesc

import (
	"net/url"
	"sort"
	"strings"
	"testing"
)

const sdl = `
"""The shop's API."""
schema { query: RootQuery mutation: Mutation }

# Products
type RootQuery {
  "Find a product by name."
  product(name: String!): Product
  products(
    category: String
    first: Int = 10
  ): [Product!]! @deprecated(reason: "use search")
  order(id: ID!, status: OrderStatus): Order
  search(filter: SearchFilter!): [Product]
  me: User
  version: String
}

extend type RootQuery {
  user(login: String!): User
}

type Mutation { deleteProduct(id: ID!): Boolean }
type Product { id: ID! name: String }
type Order { id: ID! }
type User { login: String }
enum OrderStatus { OPEN SHIPPED }
input SearchFilter { text: String }
`

func TestParseSDL(t *testing.T) {
	s, err := ParseSchemaFile([]byte(sdl))
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse("https://example.com/graphql")
	var names []string
	for _, p := range GraphQLPoints(u, s) {
		names = append(names, p.Name)
	}
	sort.Strings(names)
	// search's input object gives its text field; the enum argument of
	// order is optional, so it is left out; mutations are never tested.
	if got := strings.Join(names, " "); got != "order.id product.name products.category search.filter.text user.login" {
		t.Errorf("points: %s", got)
	}

	// An introspection result without its data wrapper.
	if _, err := ParseSchemaFile([]byte(`{"__schema":{"queryType":{"name":"Query"},"types":[]}}`)); err != nil {
		t.Errorf("bare introspection: %v", err)
	}
	if _, err := ParseSchemaFile([]byte("type Product { id: ID }")); err == nil {
		t.Error("a schema without a query type was accepted")
	}
}
