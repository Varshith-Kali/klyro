import { runBoundedProcess } from './bounded-process.ts';

export interface VersionProbeAttempt { attempt: number; exit_code: number | null; failure: string | null }
let queue: Promise<unknown> = Promise.resolve();
const inFlight=new Map<string,Promise<{stdout:string;stderr:string;attempts:VersionProbeAttempt[]}>>();

/** Process-wide serialization; a failed probe cannot poison subsequent work. */
export function serializeVersionProbe<T>(operation: () => Promise<T>): Promise<T> {
  const result = queue.then(operation, operation);
  queue = result.catch(() => undefined);
  return result;
}

export function runVersionCommand(executable: string, args: string[], timeoutMs = 15000) {
  if(!Number.isFinite(timeoutMs)||timeoutMs<1||timeoutMs>30000) throw new Error('Version probe timeout must be within 1–30000 ms');
  const env:NodeJS.ProcessEnv={PROMPTFOO_DISABLE_TELEMETRY:'1',PYTHONNOUSERSITE:'1'};
  for(const name of ['PATH','Path','SystemRoot','SYSTEMROOT','WINDIR','TEMP','TMP','TMPDIR','HOME','USERPROFILE','APPDATA','LOCALAPPDATA','UV_CACHE_DIR','UV_PYTHON_INSTALL_DIR'])if(process.env[name])env[name]=process.env[name];
  const identity=JSON.stringify([executable,args,timeoutMs,process.cwd(),env]);
  const existing=inFlight.get(identity);if(existing)return existing;
  const operation=serializeVersionProbe(async () => {
    const attempts: VersionProbeAttempt[] = [];
    const maxAttempts = timeoutMs > 15000 ? 1 : 2;
    for (let attempt = 1; attempt <= maxAttempts; attempt++) {
      try {
        const result = await runBoundedProcess(executable, args, {
          env, timeoutMs, maxBytes: 256 * 1024,
        });
        attempts.push({ attempt, exit_code: result.code, failure: result.failure });
        if (result.code === 0 && !result.failure) return { stdout: result.stdout, stderr: result.stderr, attempts };
      } catch (error) {
        const code = (error as NodeJS.ErrnoException).code;
        attempts.push({ attempt, exit_code: null, failure: code || 'probe launch failed' });
        if (code === 'ENOENT') break;
      }
    }
    // Do not copy command output/environment into an error or silently treat a retry as clearance.
    throw Object.assign(new Error('Bounded version probe failed'), { probeAttempts: attempts });
  });
  const shared=operation.finally(()=>inFlight.delete(identity));
  inFlight.set(identity,shared);return shared;
}
