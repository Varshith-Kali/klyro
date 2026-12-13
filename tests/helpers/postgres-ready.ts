import net from "node:net";

export const POSTGRES_TEST_URL = process.env.TEST_POSTGRES_URL || "postgres://postgres@127.0.0.1:5432/postgres";

export const POSTGRES_READY = await new Promise<boolean>((resolve) => {
  try {
    const parsed = new URL(POSTGRES_TEST_URL);
    const socket = net.createConnection({ host: parsed.hostname, port: Number(parsed.port || 5432) });
    const finish = (ready: boolean) => {
      socket.destroy();
      resolve(ready);
    };
    socket.setTimeout(750, () => finish(false));
    socket.once("connect", () => finish(true));
    socket.once("error", () => finish(false));
  } catch {
    resolve(false);
  }
});
