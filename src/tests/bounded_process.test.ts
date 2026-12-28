import {describe,it,expect} from "vitest";
import {readFileSync} from "node:fs";
import {runBoundedProcess} from "../../server/bounded-process.ts";
describe("generated process controls, not model benchmark evidence",()=>{
  it("preserves real nonzero exits and bounds excessive output",async()=>{
    const normal=await runBoundedProcess(process.execPath,["-e","console.log('control');process.exitCode=1"],{env:process.env,timeoutMs:5000,maxBytes:4096});
    expect(normal.code).toBe(1);expect(normal.failure).toBeNull();expect(normal.stdout.trim()).toBe("control");
    const limited=await runBoundedProcess(process.execPath,["-e","setInterval(()=>process.stdout.write('x'.repeat(8192)),5)"],{env:process.env,timeoutMs:5000,maxBytes:4096});
    expect(limited.failure).toContain("report cap");expect(Buffer.byteLength(limited.stdout)).toBeLessThanOrEqual(4096);
  });
  it("kills the owned grandchild on timeout, including Windows Python-style launchers",async()=>{
    const result=await runBoundedProcess(process.execPath,["-e","const {spawn}=require('node:child_process');const c=spawn(process.execPath,['-e','setInterval(()=>{},1000)'],{windowsHide:true,stdio:'ignore'});console.log(c.pid);setInterval(()=>{},1000)"],{env:process.env,timeoutMs:1200,maxBytes:4096});
    expect(result.failure).toContain("execution window");
    const grandchild=Number(result.stdout.trim());expect(grandchild).toBeGreaterThan(0);
    await expect.poll(() => {
      try {
        process.kill(grandchild, 0);
        if (process.platform !== "linux") return false;
        // A killed orphan can retain its PID until the runner's init process reaps it.
        const stat = readFileSync(`/proc/${grandchild}/stat`, "utf8");
        return stat.slice(stat.lastIndexOf(")") + 2, stat.lastIndexOf(")") + 3) === "Z";
      } catch (error) {
        const { code } = error as NodeJS.ErrnoException;
        if (code === "ESRCH" || (process.platform === "linux" && code === "ENOENT")) return true;
        throw error;
      }
    }, {timeout: 2000}).toBe(true);
  });
});
