// OK: only names the role / env var; reads no key.
export const CREDENTIAL_LABEL = "SUPABASE_SERVICE_ROLE_KEY";
export const LOG_SQL = "select count() from logs where role != 'service_role'";
