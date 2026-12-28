import { defineConfig } from "vitest/config";
import path from "node:path";

export default defineConfig({
  resolve: {
    alias: {
      "@klavo-io/js": path.resolve(__dirname, "packages/js/src/index.ts"),
      "@klavo-io/react": path.resolve(__dirname, "packages/react/src/index.tsx"),
      "@klavo-io/nextjs": path.resolve(__dirname, "packages/nextjs/src/index.ts"),
      "@klavo-io/node/mcp": path.resolve(__dirname, "packages/node/src/mcp.ts"),
      "@klavo-io/node": path.resolve(__dirname, "packages/node/src/index.ts"),
      "@klavo-io/mcp": path.resolve(__dirname, "packages/mcp/src/index.ts"),
      "@klavo-io/expo": path.resolve(__dirname, "packages/expo/src/index.ts"),
      "@klavo-io/cli": path.resolve(__dirname, "packages/cli/src/index.ts"),
    },
  },
  test: {
    environment: "node",
    include: ["tests/**/*.test.ts"],
  },
});
