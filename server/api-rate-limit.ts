import type { RequestHandler } from "express";

/**
 * Process-local, fixed-window admission. Keep the existing per-IP ceiling,
 * bound the number of tracked clients, and retain active buckets until expiry.
 */
export function createApiRateLimit(options: {
  limit?: number;
  windowMs?: number;
  maxClients?: number;
  now?: () => number;
} = {}): RequestHandler {
  const { limit = 300, windowMs = 60_000, maxClients = 10_000, now = Date.now } = options;
  const buckets = new Map<string, { count: number; resetAt: number }>();
  let nextSweep = 0;

  return (req, res, next) => {
    const time = now();
    if (time >= nextSweep) {
      for (const [client, bucket] of buckets) {
        if (time >= bucket.resetAt) buckets.delete(client);
      }
      nextSweep = time + windowMs;
    }
    const client = req.ip || "local";
    let bucket = buckets.get(client);
    if (!bucket || time >= bucket.resetAt) {
      if (!bucket && buckets.size >= maxClients) {
        res.setHeader("Retry-After", String(Math.max(1, Math.ceil((nextSweep - time) / 1000))));
        res.status(429).json({ error: "API admission capacity reached. Retry after the indicated delay." });
        return;
      }
      bucket = { count: 0, resetAt: time + windowMs };
      buckets.set(client, bucket);
    }
    if (bucket.count >= limit) {
      const seconds = Math.max(1, Math.ceil((bucket.resetAt - time) / 1000));
      res.setHeader("Retry-After", String(seconds));
      res.status(429).json({ error: `Rate limit exceeded (${limit} requests per window)`, retry_after_ms: seconds * 1000 });
      return;
    }
    bucket.count++;
    next();
  };
}
