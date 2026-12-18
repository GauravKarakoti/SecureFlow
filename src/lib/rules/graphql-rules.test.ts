import { describe, it, expect } from "vitest";
import { GRAPHQL_RULE_IDS, runGraphqlSecurityRules } from "./graphql-rules";
import type { FileChange } from "@/lib/armor/scanner";

function makePatch(filename: string, lines: string[]): FileChange {
  const diffBody = lines.map((line) => `+${line}`).join("\n");
  return {
    filename,
    patch: `@@ -0,0 +1,${lines.length} @@\n${diffBody}`,
  };
}

describe("GraphQL Security Rules (#2838)", () => {
  describe("Positive fixtures (Apollo Server, graphql-js, and GraphQL Yoga)", () => {
    it("flags unguarded introspection and missing depth/cost limits in Apollo Server", () => {
      const findings = runGraphqlSecurityRules([
        makePatch("src/graphql/apollo.ts", [
          'import { ApolloServer } from "@apollo/server";',
          "export const server = new ApolloServer({",
          "  typeDefs,",
          "  resolvers,",
          "  introspection: true,",
          "});",
        ]),
      ]);

      expect(findings).toHaveLength(2);
      const introspectionFinding = findings.find((f) =>
        f.matchedSignatures?.includes(GRAPHQL_RULE_IDS.INTROSPECTION_ENABLED),
      );
      const depthFinding = findings.find((f) =>
        f.matchedSignatures?.includes(GRAPHQL_RULE_IDS.NO_DEPTH_OR_COST_LIMIT),
      );

      expect(introspectionFinding).toBeDefined();
      expect(introspectionFinding!.lineStart).toBe(5);
      expect(introspectionFinding!.remediation).toContain("NODE_ENV");
      expect(introspectionFinding!.description).toContain("Remediation:");

      expect(depthFinding).toBeDefined();
      expect(depthFinding!.severity).toBe("HIGH");
      expect(depthFinding!.lineStart).toBe(2);
      expect(depthFinding!.remediation).toContain("depthLimit");
    });

    it("flags unguarded graphiql/introspection and missing depth/cost limits in GraphQL Yoga", () => {
      const findings = runGraphqlSecurityRules([
        makePatch("src/graphql/yoga.ts", [
          'import { createYoga } from "graphql-yoga";',
          "export const yoga = createYoga({",
          "  schema,",
          "  graphiql: true,",
          "});",
        ]),
      ]);

      expect(findings).toHaveLength(2);
      expect(
        findings.some((f) => f.matchedSignatures?.includes(GRAPHQL_RULE_IDS.INTROSPECTION_ENABLED)),
      ).toBe(true);
      const depthFinding = findings.find((f) =>
        f.matchedSignatures?.includes(GRAPHQL_RULE_IDS.NO_DEPTH_OR_COST_LIMIT),
      );
      expect(depthFinding).toBeDefined();
      expect(depthFinding!.remediation).toContain("createYoga");
    });

    it("flags unguarded graphiql and missing depth/complexity limits in graphql-js (express-graphql & graphql-http)", () => {
      const findings = runGraphqlSecurityRules([
        makePatch("src/graphql/express-server.ts", [
          'import { graphqlHTTP } from "express-graphql";',
          "app.use('/graphql', graphqlHTTP({",
          "  schema,",
          "  graphiql: true,",
          "}));",
        ]),
        makePatch("src/graphql/http-server.ts", [
          'import { createHandler } from "graphql-http/lib/use/http";',
          'import { buildSchema } from "graphql";',
          "const schema = buildSchema('type Query { hello: String }');",
          "export const handler = createHandler({",
          "  schema,",
          "});",
        ]),
      ]);

      expect(findings).toHaveLength(3);
      expect(
        findings.filter((f) =>
          f.matchedSignatures?.includes(GRAPHQL_RULE_IDS.NO_DEPTH_OR_COST_LIMIT),
        ),
      ).toHaveLength(2);
      expect(
        findings.filter((f) =>
          f.matchedSignatures?.includes(GRAPHQL_RULE_IDS.INTROSPECTION_ENABLED),
        ),
      ).toHaveLength(1);
    });
  });

  describe("Negative fixtures (guarded introspection & depth/cost limits configured)", () => {
    it("does NOT flag Apollo Server when introspection is disabled in production and depthLimit is configured", () => {
      const findings = runGraphqlSecurityRules([
        makePatch("src/graphql/safe-apollo.ts", [
          'import { ApolloServer } from "@apollo/server";',
          'import depthLimit from "graphql-depth-limit";',
          "export const server = new ApolloServer({",
          "  typeDefs,",
          "  resolvers,",
          '  introspection: process.env.NODE_ENV !== "production",',
          "  validationRules: [depthLimit(7)],",
          "});",
        ]),
      ]);

      expect(findings).toHaveLength(0);
    });

    it("does NOT flag Apollo Server when introspection is false and complexity rule is set", () => {
      const findings = runGraphqlSecurityRules([
        makePatch("src/graphql/safe-apollo-false.ts", [
          'import { ApolloServer } from "@apollo/server";',
          'import { createComplexityRule } from "graphql-query-complexity";',
          "export const server = new ApolloServer({",
          "  typeDefs,",
          "  resolvers,",
          "  introspection: false,",
          "  validationRules: [createComplexityRule({ maximumComplexity: 500 })],",
          "});",
        ]),
      ]);

      expect(findings).toHaveLength(0);
    });

    it("does NOT flag GraphQL Yoga with env-guarded graphiql, useDisableIntrospection, and armor/depth limits", () => {
      const findings = runGraphqlSecurityRules([
        makePatch("src/graphql/safe-yoga.ts", [
          'import { createYoga } from "graphql-yoga";',
          'import { useDisableIntrospection } from "@envelop/disable-introspection";',
          'import { maxDepthPlugin } from "@escape.tech/graphql-armor-max-depth";',
          "export const yoga = createYoga({",
          "  schema,",
          '  graphiql: process.env.NODE_ENV !== "production",',
          "  plugins: [",
          "    useDisableIntrospection({ isDisabled: () => process.env.NODE_ENV === 'production' }),",
          "    maxDepthPlugin({ n: 6 }),",
          "  ],",
          "});",
        ]),
      ]);

      expect(findings).toHaveLength(0);
    });

    it("does NOT flag graphql-js express-graphql using NoSchemaIntrospectionCustomRule and depthLimit", () => {
      const findings = runGraphqlSecurityRules([
        makePatch("src/graphql/safe-express.ts", [
          'import { graphqlHTTP } from "express-graphql";',
          'import { NoSchemaIntrospectionCustomRule } from "graphql";',
          'import depthLimit from "graphql-depth-limit";',
          "app.use('/graphql', graphqlHTTP({",
          "  schema,",
          "  graphiql: false,",
          '  validationRules: process.env.NODE_ENV === "production" ? [NoSchemaIntrospectionCustomRule, depthLimit(6)] : [depthLimit(6)],',
          "}));",
        ]),
      ]);

      expect(findings).toHaveLength(0);
    });

    it("ignores non-GraphQL createHandler calls and commented-out server code", () => {
      const findings = runGraphqlSecurityRules([
        makePatch("src/rest/handler.ts", [
          'import { createHandler } from "some-http-lib";',
          "export const handler = createHandler({ route: '/health' });",
        ]),
        makePatch("src/graphql/commented.ts", [
          "// const s = new ApolloServer({ typeDefs, resolvers, introspection: true });",
        ]),
      ]);

      expect(findings).toHaveLength(0);
    });
  });

  describe("Configuration & rule disabling", () => {
    it("respects enabled: false and disabledRules", () => {
      const patch = [
        makePatch("src/graphql/apollo.ts", [
          "export const server = new ApolloServer({",
          "  typeDefs,",
          "  resolvers,",
          "  introspection: true,",
          "});",
        ]),
      ];

      expect(runGraphqlSecurityRules(patch, { enabled: false })).toEqual([]);

      const depthOnly = runGraphqlSecurityRules(patch, {
        disabledRules: [GRAPHQL_RULE_IDS.INTROSPECTION_ENABLED],
      });
      expect(depthOnly).toHaveLength(1);
      expect(depthOnly[0]!.matchedSignatures).toContain(GRAPHQL_RULE_IDS.NO_DEPTH_OR_COST_LIMIT);
    });
  });
});
