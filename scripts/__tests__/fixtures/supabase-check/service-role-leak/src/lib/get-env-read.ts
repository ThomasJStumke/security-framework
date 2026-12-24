// Leak: reads the key through a helper in a file that can be bundled for the browser.
import { getEnv } from "./env";
export const key = getEnv("SUPABASE_SERVICE_ROLE_KEY");
