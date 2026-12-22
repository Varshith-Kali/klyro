import path from "node:path";

/** The HTTP API currently owns a single SQLite evidence store and durable queue. */
export function validateListenerConfig(env:NodeJS.ProcessEnv,adminConfigured:boolean){
  const host=env.HOST?.trim()||"127.0.0.1";
  const port=Number(env.PORT||3000);
  if(!Number.isSafeInteger(port)||port<1||port>65535)throw new Error("PORT must be an integer between 1 and 65535.");
  if(env.KLYRO_STORAGE_BACKEND&&env.KLYRO_STORAGE_BACKEND!=="sqlite")throw new Error("The API deployment currently requires SQLite. PostgreSQL is available only for the separate worker queue adapter.");
  if(env.NODE_ENV==="production"&&!["127.0.0.1","::1","localhost"].includes(host)){
    if(env.KLYRO_LOCAL_ADMIN==="1")throw new Error("Disable workstation administrator access before binding a non-loopback production listener.");
    const dbPath=(env.KLYRO_DB_PATH||env.WARDEN_DB_PATH||"").trim();
    if(!dbPath||!path.isAbsolute(dbPath)||dbPath===":memory:")throw new Error("Non-loopback production requires an explicit absolute persistent KLYRO_DB_PATH.");
    if(!adminConfigured)throw new Error("Provision an administrator, scoped environment key or OIDC before exposing the production listener.");
  }
  return {host,port};
}
