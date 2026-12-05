import { createFileRoute } from "@tanstack/react-router";
export const Route = createFileRoute("/api/thing")({
  server: { handlers: { GET: async () => db.from("server_route_only").select("*") } },
});
