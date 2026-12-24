import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [react()],
  server: {
    host: "127.0.0.1",
    port: 5101,
    strictPort: true,
    proxy: { "/api": "http://127.0.0.1:8101" },
  },
  // The content security policy allows no inline data for scripts or styles.
  build: { assetsInlineLimit: 0, sourcemap: false },
  test: { environment: "jsdom", include: ["src/**/*.test.{ts,tsx}"], maxWorkers: 1 },
});
