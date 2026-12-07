// Apollo Server 5 and GraphQL Yoga 5, chosen by MODE, with the lab's
// schema and in-memory resolvers (nothing is stored).
const fs = require("fs");
const typeDefs = fs.readFileSync(__dirname + "/schema.graphql", "utf8");
const users = [{ id: "1", name: "Alice", email: "alice@example.com" }, { id: "2", name: "Bob", email: "bob@example.com" }];
const resolvers = {
  Query: {
    user: (_, { id }) => users.find((u) => u.id === id),
    users: () => users,
    me: () => users[0],
    product: (_, { name }) => `No product named ${name}`,
  },
  Mutation: {
    updateEmail: (_, { email }) => ({ ...users[0], email }),
    login: () => null,
  },
};
const mode = process.env.MODE;

async function apollo() {
  const { ApolloServer } = require("@apollo/server");
  const { startStandaloneServer } = require("@apollo/server/standalone");
  const opts = { typeDefs, resolvers };
  if (mode === "apollo-hardened") opts.hideSchemaDetailsFromClientErrors = true;
  if (mode === "apollo-dev") Object.assign(opts, { allowBatchedHttpRequests: true, csrfPrevention: false });
  const server = new ApolloServer(opts);
  const { url } = await startStandaloneServer(server, { listen: { port: 8000 } });
  console.log(mode, process.env.NODE_ENV, url);
}

function yoga() {
  const { createYoga, createSchema } = require("graphql-yoga");
  const { createServer } = require("http");
  const plugins = [];
  if (mode === "yoga-csrf") {
    const { useCSRFPrevention } = require("@graphql-yoga/plugin-csrf-prevention");
    plugins.push(useCSRFPrevention({ requestHeaders: ["x-graphql-yoga-csrf"] }));
  }
  const y = createYoga({ schema: createSchema({ typeDefs, resolvers }), plugins });
  createServer(y).listen(8000, () => console.log("yoga on 8000"));
}

if (mode.startsWith("yoga")) yoga();
else apollo();
