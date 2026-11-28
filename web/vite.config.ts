import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// The page reads only the public EVM RPC, which sends CORS headers, so the build is plain static files.
// base "./" lets it be served from any path.
export default defineConfig({
  base: "./",
  plugins: [react()],
  server: { port: 5173 },
});
