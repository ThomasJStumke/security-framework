import { admin } from "./admin";
export const log = () => admin.from("server_only_log").insert({});
