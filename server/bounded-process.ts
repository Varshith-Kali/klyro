import {execFile,spawn} from "node:child_process";

/** Bound scanner output and terminate the owned process tree before its launcher exits. */
export function runBoundedProcess(executable:string,args:string[],options:{env:NodeJS.ProcessEnv;timeoutMs:number;maxBytes:number;cwd?:string}):Promise<{stdout:string;stderr:string;code:number;failure:string|null}>{
  return new Promise((resolve,reject)=>{
    const child=spawn(executable,args,{env:options.env,cwd:options.cwd,windowsHide:true,detached:process.platform!=="win32",stdio:["ignore","pipe","pipe"]});
    const stdout:Buffer[]=[],stderr:Buffer[]=[];
    let size=0,closed=false,failure:string|null=null;
    const stop=(reason:string)=>{
      if(closed||failure)return;
      failure=reason;
      if(process.platform==="win32"&&child.pid){
        execFile("taskkill",["/PID",String(child.pid),"/T","/F"],{windowsHide:true,timeout:5000},()=>{if(!closed)child.kill("SIGKILL");});
      }else if(child.pid){
        try{process.kill(-child.pid,"SIGKILL");}catch{child.kill("SIGKILL");}
      }
    };
    const timer=setTimeout(()=>stop(`Scanner process exceeded the bounded ${options.timeoutMs} ms execution window`),options.timeoutMs);
    const capture=(target:Buffer[],chunk:Buffer)=>{
      if(failure)return;
      const available=Math.max(0,options.maxBytes-size);
      if(available)target.push(Buffer.from(chunk.subarray(0,available)));
      size+=chunk.length;
      if(size>options.maxBytes)stop(`Scanner output exceeded the ${options.maxBytes} byte report cap`);
    };
    child.stdout.on("data",chunk=>capture(stdout,chunk));
    child.stderr.on("data",chunk=>capture(stderr,chunk));
    child.once("error",error=>{closed=true;clearTimeout(timer);reject(error);});
    child.once("close",code=>{
      closed=true;clearTimeout(timer);
      resolve({stdout:Buffer.concat(stdout).toString("utf8"),stderr:Buffer.concat(stderr).toString("utf8"),code:code??1,failure});
    });
  });
}
