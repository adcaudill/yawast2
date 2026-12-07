// express-graphql 0.12 (deprecated, still widely deployed) with GraphiQL,
// as its README shows it.
const fs = require("fs");
const express = require("express");
const { graphqlHTTP } = require("express-graphql");
const { buildSchema } = require("graphql");
const schema = buildSchema(fs.readFileSync(__dirname + "/schema.graphql", "utf8"));
const users = [{ id: "1", name: "Alice", email: "alice@example.com" }, { id: "2", name: "Bob", email: "bob@example.com" }];
const root = {
  user: ({ id }) => users.find((u) => u.id === id),
  users: () => users,
  me: () => users[0],
  product: ({ name }) => `No product named ${name}`,
  updateEmail: ({ email }) => ({ ...users[0], email }),
  login: () => null,
};
const app = express();
app.use("/graphql", graphqlHTTP({ schema, rootValue: root, graphiql: true }));
app.listen(8000);
