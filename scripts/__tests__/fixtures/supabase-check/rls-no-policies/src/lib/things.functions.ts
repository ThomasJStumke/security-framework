import { createServerFn } from "@tanstack/react-start";
export const listThings = createServerFn({ method: "GET" }).handler(async () => db.from("server_fn_only").select("*"));
