import path from "node:path";
import {restoreDatabaseFile} from "../server/db.ts";

const [source,target,...extra]=process.argv.slice(2);
if(!source||!target||extra.length||source===":memory:"||target===":memory:"){
  console.error("Usage: node --import tsx scripts/restore-database.mjs <backup-file> <new-database-file>");
  process.exitCode=2;
}else{
  try{
    const backup=path.resolve(source),destination=path.resolve(target);
    if(backup===destination)throw new Error("Backup and restored database paths must differ.");
    console.log(JSON.stringify(restoreDatabaseFile(backup,destination),null,2));
  }catch(error){
    console.error(error instanceof Error?error.message:"Database restore failed.");
    process.exitCode=1;
  }
}
