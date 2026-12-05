import { supabase } from "./client";
export const listWidgets = () => supabase.from("widgets").select("*");
