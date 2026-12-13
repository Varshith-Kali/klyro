import crypto from "node:crypto";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { verifyOidcBearerToken } from "../../server/security.ts";

const envKeys = [
  "NODE_ENV",
  "KLYRO_OIDC_ISSUER",
  "KLYRO_OIDC_AUDIENCE",
  "KLYRO_OIDC_JWKS_URL",
  "KLYRO_OIDC_HS256_SECRET",
  "KLYRO_OIDC_ALLOW_HS256_DEV",
] as const;
const previous = new Map<string, string | undefined>();

afterEach(() => {
  for (const key of envKeys) {
    const value = previous.get(key);
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
  previous.clear();
});

describe("OIDC RS256/JWKS verification", () => {
  it("pins RS256 and enforces signature, expiry, issuer, audience, and subject", async () => {
    for (const key of envKeys) previous.set(key, process.env[key]);
    process.env.NODE_ENV = "test";
    process.env.KLYRO_OIDC_ISSUER = "https://issuer.example.test/";
    process.env.KLYRO_OIDC_AUDIENCE = "klyro-api";
    process.env.KLYRO_OIDC_HS256_SECRET = "must-not-enable-in-test";
    process.env.KLYRO_OIDC_ALLOW_HS256_DEV = "1";

    const { privateKey, publicKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
    const jwk = publicKey.export({ format: "jwk" }) as crypto.JsonWebKey;
    const boundaryKid = "k".repeat(128);
    const jwks = { keys: [
      { ...jwk, kid: "test-key-1", use: "sig", alg: "RS256", key_ops: ["verify"] },
      { ...jwk, kid: boundaryKid, use: "sig", alg: "RS256", key_ops: ["verify"] },
    ] };
    let jwksRequests = 0;
    const server = http.createServer((_req, res) => {
      jwksRequests++;
      res.writeHead(200, { "content-type": "application/json", "cache-control": "public, max-age=60" });
      res.end(JSON.stringify(jwks));
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    process.env.KLYRO_OIDC_JWKS_URL = `http://127.0.0.1:${(server.address() as AddressInfo).port}/jwks-${crypto.randomUUID()}`;

    const token = (header: Record<string, unknown>, claims: Record<string, unknown>) => {
      const h = Buffer.from(JSON.stringify(header)).toString("base64url");
      const p = Buffer.from(JSON.stringify(claims)).toString("base64url");
      const message = Buffer.from(`${h}.${p}`);
      const sig = header.alg === "RS256"
        ? crypto.sign("RSA-SHA256", message, privateKey)
        : crypto.createHmac("sha256", publicKey.export({ format: "pem", type: "spki" })).update(message).digest();
      return `${h}.${p}.${sig.toString("base64url")}`;
    };
    const validClaims = {
      iss: "https://issuer.example.test/",
      aud: ["other-service", "klyro-api"],
      sub: "qa-user",
      tenant_id: "tenant-qa",
      role: "analyst",
      scopes: ["read:scans"],
      exp: Math.floor(Date.now() / 1000) + 120,
    };
    try {
      const validToken = token({ alg: "RS256", kid: "test-key-1", typ: "JWT" }, validClaims);
      const valid = await verifyOidcBearerToken(validToken);
      expect(valid).toMatchObject({ username: "qa-user", tenant_id: "tenant-qa", role: "analyst", auth_method: "oidc" });
      expect(jwksRequests).toBe(1);
      expect(await verifyOidcBearerToken(token({ alg: "RS256", kid: boundaryKid }, validClaims))).toMatchObject({ username: "qa-user" });
      expect(await verifyOidcBearerToken(`${validToken}.extra-segment`)).toBeNull();
      const localJwksUrl = process.env.KLYRO_OIDC_JWKS_URL;
      process.env.KLYRO_OIDC_JWKS_URL = "http://example.invalid/jwks";
      expect(await verifyOidcBearerToken(validToken)).toBeNull();
      process.env.KLYRO_OIDC_JWKS_URL = localJwksUrl;
      expect(await verifyOidcBearerToken(token({ alg: "HS256", kid: "test-key-1", typ: "JWT" }, validClaims))).toBeNull();
      expect(await verifyOidcBearerToken(token({ alg: "RS256", kid: "test-key-1" }, { ...validClaims, exp: 1 }))).toBeNull();
      expect(await verifyOidcBearerToken(token({ alg: "RS256", kid: "test-key-1" }, { ...validClaims, iss: "https://wrong.example.test/" }))).toBeNull();
      expect(await verifyOidcBearerToken(token({ alg: "RS256", kid: "test-key-1" }, { ...validClaims, aud: "wrong-api" }))).toBeNull();
      expect(await verifyOidcBearerToken(token({ alg: "RS256", kid: "test-key-1" }, { ...validClaims, sub: "" }))).toBeNull();
      expect(await verifyOidcBearerToken(token({ alg: "RS256", kid: "test-key-1" }, { ...validClaims, nbf: Math.floor(Date.now() / 1000) + 600 }))).toBeNull();
      expect(await verifyOidcBearerToken(token({ alg: "RS256", kid: "test-key-1" }, { ...validClaims, nbf: "not-a-date" }))).toBeNull();
      expect(await verifyOidcBearerToken(token({ alg: "RS256", kid: "test-key-1" }, { ...validClaims, exp: null }))).toBeNull();
      expect(await verifyOidcBearerToken(token({ alg: "RS256", kid: "test-key-1" }, { ...validClaims, sub: "u".repeat(257) }))).toBeNull();
      expect(await verifyOidcBearerToken(token({ alg: "RS256", kid: "test-key-1", crit: ["b64"] }, validClaims))).toBeNull();
      expect(await verifyOidcBearerToken(token({ alg: "RS256", kid: "test-key-1", jku: "https://attacker.invalid/jwks" }, validClaims))).toBeNull();
      expect(await verifyOidcBearerToken(token({ alg: "RS256", kid: "test-key-1", x5u: "https://attacker.invalid/cert" }, validClaims))).toBeNull();
      expect(await verifyOidcBearerToken(token({ alg: "RS256", kid: "k".repeat(129) }, validClaims))).toBeNull();
      expect(await verifyOidcBearerToken(token({ alg: "none", kid: "test-key-1" }, validClaims))).toBeNull();
      const [signatureHeader, signaturePayload, signatureValue] = validToken.split(".");
      const corruptedSignature = Buffer.from(signatureValue, "base64url");
      corruptedSignature[0] ^= 0x01;
      const badSignature = `${signatureHeader}.${signaturePayload}.${corruptedSignature.toString("base64url")}`;
      expect(await verifyOidcBearerToken(badSignature)).toBeNull();
      expect(await verifyOidcBearerToken(`${validToken}${"x".repeat(16_385)}`)).toBeNull();
      expect(await verifyOidcBearerToken(token({ alg: "RS256", kid: "test-key-1" }, {
        ...validClaims,
        role: "root",
        scopes: ["read:scans", "delete:everything"],
        tenant_id: undefined,
      }))).toMatchObject({ role: "viewer", scopes: ["read:scans"], tenant_id: "default" });
      expect(await verifyOidcBearerToken(token({ alg: "RS256", kid: "missing-key" }, validClaims))).toBeNull();
      expect(jwksRequests).toBe(2);
      expect(await verifyOidcBearerToken(token({ alg: "RS256", kid: "other-missing-key" }, validClaims))).toBeNull();
      expect(jwksRequests).toBe(2);
    } finally {
      await new Promise<void>((resolve, reject) => server.close((err) => err ? reject(err) : resolve()));
    }
  });
});
