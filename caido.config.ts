import { defineConfig } from "@caido-community/dev";
import tailwindcss from "@tailwindcss/vite";
import vue from "@vitejs/plugin-vue";
import path from "path";

export default defineConfig({
  id: "rummage",
  name: "Rummage",
  description:
    "Passive security scanner: watches in-scope traffic and reports vulnerabilities and misconfigurations — weak/known signing secrets, exposed secrets, misconfigured headers and more — into Caido's Findings. Offline, one install.",
  version: "0.1.1",
  author: {
    name: "novakele",
    email: "novakele@pm.me",
    url: "https://github.com/novakele/Rummage",
  },
  plugins: [
    {
      kind: "backend",
      id: "backend",
      root: "packages/backend",
    },
    {
      kind: "frontend",
      id: "frontend",
      root: "packages/frontend",
      backend: {
        id: "backend",
      },
      vite: {
        plugins: [vue(), tailwindcss()],
        build: {
          rollupOptions: {
            external: ["@caido/frontend-sdk", "vue"],
          },
        },
        resolve: {
          alias: [
            {
              find: "@",
              replacement: path.resolve(__dirname, "packages/frontend/src"),
            },
          ],
        },
      },
    },
  ],
});
