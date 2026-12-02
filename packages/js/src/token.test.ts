import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { SignJWT, exportJWK, generateKeyPair } from "jose";
import { createAttestationVerifier, createVerifier, principalFromClaims, KithAuthError, type AccessClaims } from "./token.ts";
import { Engine } from "./authz.ts";

test("verifies an at+jwt and maps claims to a principal", async () => {
  const { publicKey, privateKey } = await generateKeyPair("EdDSA", { crv: "Ed25519" });
  const jwk = { ...(await exportJWK(publicKey)), kid: "k1", alg: "EdDSA" };
  const now = Math.floor(Date.now() / 1000);
  const token = await new SignJWT({ groups: ["finance"], roles: ["billing-reader"], attrs: { email: "ada@acme.test" }, aal: 2, amr: ["hwk"], act: { sub: "did:kith:agent" } })
    .setProtectedHeader({ alg: "EdDSA", typ: "at+jwt", kid: "k1" })
    .setIssuer("http://hub").setAudience("api").setSubject("did:kith:ada").setIssuedAt(now).setExpirationTime(now + 60).setJti("j")
    .sign(privateKey);
  const verify = createVerifier({ issuer: "http://hub", audience: "api", jwks: { keys: [jwk] } });
  const p = principalFromClaims(await verify(token));
  assert.equal(p.id, "did:kith:ada");
  assert.equal(p.attrs.aal, 2);
  assert.equal(p.actor, "did:kith:agent");
  await assert.rejects(createVerifier({ issuer: "http://hub", audience: "other", jwks: { keys: [jwk] } })(token));
});

// A policy reads the instance as principal.inst (spec 3.2.1, 4.2): it can refuse a swarm's
// workers an action, a token with no instance is not one, and nothing but the claim makes one.
test("a policy reads the instance label", () => {
  const engine = new Engine({
    version: 1,
    policies: 'permit(principal, action, resource);\nforbid(principal, action == Action::"Mutation.pay", resource) when { principal has inst && principal.inst like "worker-*" };',
  } as any);
  const mayPay = (inst?: string, attr?: string) => {
    const c: AccessClaims = { iss: "i", sub: "did:kith:ada", aud: "a", iat: 0, exp: 1, jti: "j", groups: [], roles: [], attrs: attr ? { inst: attr } : {}, aal: 1, amr: ["swk", "agent"], inst };
    return engine.authorize(principalFromClaims(c), "Mutation.pay", { type: "Operation", id: "Mutation.pay" }, {}).allowed;
  };
  assert.equal(mayPay("worker-7"), false, "a worker is refused");
  assert.equal(mayPay("planner"), true, "another label is not the one the policy names");
  assert.equal(mayPay(), true, "no instance, no match");
  assert.equal(mayPay(undefined, "worker-7"), true, "an attribute named inst is not an instance");
  assert.equal(mayPay("worker-7", "planner"), false, "the claim wins over an attribute of that name");
});

const vectors = JSON.parse(readFileSync(new URL("../../../spec/test-vectors/tokens.json", import.meta.url), "utf8"));

// The same cases every implementation runs (spec 3.5): a resource server accepts a
// token if and only if the vector says so.
for (const c of vectors.cases as { name: string; token: string; valid: boolean; claims?: Record<string, unknown>; principal_inst?: string | null; resource_org?: string; groups_kept?: string[] }[]) {
  test(`token vectors: ${c.name}`, async () => {
    const verify = createVerifier({ issuer: vectors.issuer, audience: vectors.audience, jwks: vectors.jwks, clockTolerance: vectors.leeway, now: () => vectors.now });
    if (!c.valid) {
      await assert.rejects(verify(c.token), KithAuthError);
      return;
    }
    const got = await verify(c.token);
    for (const [k, v] of Object.entries(c.claims ?? {})) assert.deepEqual((got as any)[k], v, k);
    // The instance label reaches policies as the principal's `inst`, from the claim alone.
    if ("principal_inst" in c) assert.equal(principalFromClaims(got).attrs.inst ?? null, c.principal_inst, "principal inst");
    if (c.resource_org) {
      // A resource server configured with an org keeps memberships only from that org (spec 10.8).
      const scoped = await createVerifier({ issuer: vectors.issuer, audience: vectors.audience, jwks: vectors.jwks, clockTolerance: vectors.leeway, now: () => vectors.now, org: c.resource_org })(c.token);
      assert.deepEqual(scoped.groups, c.groups_kept, "groups_kept");
      if (!c.groups_kept?.length) assert.equal(scoped.assumed, undefined, "another org's assumed role");
      if (!c.groups_kept?.length) assert.deepEqual(scoped.roles, [], "roles dropped too");
      assert.equal(scoped.sub, got.sub, "still authenticates");
    }
  });
}

const attestations = JSON.parse(readFileSync(new URL("../../../spec/test-vectors/attestations.json", import.meta.url), "utf8"));

// An app accepts "this is that account" if and only if the vector says so (spec 7.8.1, 7.8.2).
for (const c of attestations.cases as { name: string; token: string; valid: boolean; audience?: string; claims?: Record<string, unknown> }[]) {
  test(`attestation vectors: ${c.name}`, async () => {
    const verify = createAttestationVerifier({ issuer: attestations.issuer, audience: c.audience ?? attestations.audience, jwks: attestations.jwks, clockTolerance: attestations.leeway, now: () => attestations.now });
    if (!c.valid) {
      await assert.rejects(verify(c.token), KithAuthError);
      return;
    }
    const got = await verify(c.token);
    for (const [k, v] of Object.entries(c.claims ?? {})) assert.deepEqual((got as any)[k], v, k);
  });
}
