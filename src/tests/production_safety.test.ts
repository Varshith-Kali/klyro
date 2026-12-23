import {describe,it,expect,vi} from "vitest";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import net from "node:net";
import {once} from "node:events";
import {spawnSync} from "node:child_process";
import {DatabaseSync} from "node:sqlite";
import {createWardenApp} from "../../server/app.ts";
import {backupDatabaseFile,restoreDatabaseFile,initDatabase} from "../../server/db.ts";
import {validateListenerConfig} from "../../server/listener-config.ts";

describe("production admission and recovery",()=>{
  it("rejects a duplicate listener before creating or recovering a database",async()=>{
    const dir=fs.mkdtempSync(path.join(os.tmpdir(),"klyro-listener-"));
    const database=path.join(dir,"instance.sqlite");
    const listener=net.createServer().listen(0,"127.0.0.1");
    try{
      await once(listener,"listening");
      const address=listener.address();
      if(!address||typeof address==="string")throw Error("Expected a TCP listener");
      const result=spawnSync(process.execPath,["--import","tsx","server.ts"],{
        cwd:process.cwd(),env:{...process.env,NODE_ENV:"development",HOST:"127.0.0.1",PORT:String(address.port),KLYRO_STORAGE_BACKEND:"sqlite",KLYRO_DB_PATH:database},
        encoding:"utf8",timeout:12_000,windowsHide:true,
      });
      expect(result.error).toBeUndefined();
      expect(result.status).toBe(1);
      expect(result.stderr).toContain("EADDRINUSE");
      expect(fs.existsSync(database)).toBe(false);
    }finally{
      await new Promise<void>(resolve=>listener.close(()=>resolve()));
      for(const name of fs.readdirSync(dir))fs.unlinkSync(path.join(dir,name));
      fs.rmdirSync(dir);
    }
  },18_000);
  it("refuses an exposed, unconfigured API or unsupported storage backend",()=>{
    const env={NODE_ENV:"production",HOST:"0.0.0.0",KLYRO_DB_PATH:path.resolve("data","production.sqlite")};
    expect(()=>validateListenerConfig(env,false)).toThrow(/Provision an administrator/);
    expect(()=>validateListenerConfig({...env,KLYRO_LOCAL_ADMIN:"1"},true)).toThrow(/Disable workstation/);
    expect(()=>validateListenerConfig({...env,KLYRO_DB_PATH:""},true)).toThrow(/persistent KLYRO_DB_PATH/);
    expect(()=>validateListenerConfig({...env,KLYRO_STORAGE_BACKEND:"postgres"},true)).toThrow(/requires SQLite/);
    expect(validateListenerConfig(env,true)).toEqual({host:"0.0.0.0",port:3000});
    expect(validateListenerConfig({NODE_ENV:"production",KLYRO_LOCAL_ADMIN:"1"},false)).toEqual({host:"127.0.0.1",port:3000});
  });
  it("rejects a forwarded first-run claim and preserves direct workstation bootstrap",async()=>{
    vi.stubEnv("HOST","127.0.0.1");
    vi.stubEnv("KLYRO_LOCAL_ADMIN","0");
    vi.stubEnv("KLYRO_API_KEY","");
    vi.stubEnv("WARDEN_API_KEY","");
    const instance=createWardenApp({rootDir:process.cwd(),dbPath:":memory:"});
    const server=instance.app.listen(0,"127.0.0.1");
    await new Promise<void>(resolve=>server.once("listening",resolve));
    try{
      const url=`http://127.0.0.1:${(server.address() as {port:number}).port}/api/auth/claim`;
      const body=JSON.stringify({username:"bootstrap-control",password:"Generated-Control-123!"});
      expect((await fetch(url,{method:"POST",headers:{"Content-Type":"application/json","X-Forwarded-For":"192.0.2.1"},body})).status).toBe(403);
      expect((await fetch(url,{method:"POST",headers:{"Content-Type":"application/json"},body})).status).toBe(201);
    }finally{
      server.closeAllConnections();await new Promise<void>(resolve=>server.close(()=>resolve()));await instance.close();vi.unstubAllEnvs();
    }
  });
  it("snapshots committed WAL data under an active reader and refuses overwrite or restore onto an existing database",()=>{
    const dir=fs.mkdtempSync(path.join(os.tmpdir(),"klyro-recovery-"));
    const source=path.join(dir,"source.sqlite"),destination=path.join(dir,"backup.sqlite"),restored=path.join(dir,"restored.sqlite");
    const db=initDatabase(source),reader=new DatabaseSync(source);
    try{
      db.exec("CREATE TABLE snapshot_control(value INTEGER); INSERT INTO snapshot_control VALUES(1); PRAGMA wal_checkpoint(TRUNCATE);");
      reader.exec("BEGIN");
      expect(reader.prepare("SELECT value FROM snapshot_control").all()).toHaveLength(1);
      db.exec("INSERT INTO snapshot_control VALUES(2)");
      backupDatabaseFile(db,source,destination);
      restoreDatabaseFile(destination,restored);
      const copy=new DatabaseSync(restored,{readOnly:true});
      try{expect(copy.prepare("SELECT value FROM snapshot_control ORDER BY value").all().map(row=>row.value)).toEqual([1,2]);}finally{copy.close();}
      expect(()=>backupDatabaseFile(db,source,destination)).toThrow(/new database path/);
      expect(()=>restoreDatabaseFile(destination,source)).toThrow(/fresh destination/);
      expect(db.prepare("SELECT value FROM snapshot_control").all()).toHaveLength(2);
    }finally{reader.close();db.close();for(const name of fs.readdirSync(dir)){fs.unlinkSync(path.join(dir,name));}fs.rmdirSync(dir);}
  });
});
