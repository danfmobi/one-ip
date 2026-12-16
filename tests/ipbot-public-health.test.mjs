import assert from "node:assert/strict";
import { test } from "node:test";
import { hasPartnerProfile, ipProfile } from "../worker/ipbot.js";
import {
  normalizePublicHealth,
  publicHealthRetryAfter,
} from "../worker/ipbot-health.js";

// Test fixture models the live public health schema, not real-world assessments.
const fixture = {
  ip: "8.8.8.8",
  country: "United States",
  region: "California",
  city: "Example City",
  isp: "Example Provider",
  asn: 15169,
  checked_at: "2026-12-16T15:14:35.751758732Z",
  score: 99,
  status: "good",
  flags: {
    abuser: false,
    crawler: false,
    datacenter: true,
    mobile: false,
    proxy: false,
    residential: false,
    tor: false,
    vpn: false,
  },
  purity: { score: 74 },
  risk: { score: 25 },
};

async function withFetch(handler, run) {
  const original = globalThis.fetch;
  globalThis.fetch = handler;
  try {
    await run();
  } finally {
    globalThis.fetch = original;
  }
}

test("public health is the default and no partner Origin is borrowed", async () => {
  assert.equal(hasPartnerProfile({}), false);
  await withFetch(
    async (url, init) => {
      assert.equal(url, "https://api.ipbot.net/api/ip/health?ip=8.8.8.8");
      assert.equal(init.headers.Origin, undefined);
      assert.equal(init.headers.Authorization, undefined);
      assert.equal(init.redirect, "manual");
      return Response.json(fixture);
    },
    async () => {
      const profile = await ipProfile("8.8.8.8", {});
      assert.equal(profile._one_ip_source, "public-health");
      assert.equal(profile._one_ip_checked_at, fixture.checked_at);
      assert.equal(profile.health_score, 99);
      assert.equal(profile.health_status, "good");
      assert.equal(profile.trust_score, undefined);
      assert.equal(profile.country, fixture.country);
      assert.equal(profile.region, fixture.region);
      assert.equal(profile.city, fixture.city);
      assert.equal(profile.isp, fixture.isp);
      assert.equal(profile.asn, fixture.asn);
      assert.equal(profile.is_datacenter, true);
      assert.equal(profile.is_vpn, false);
      assert.equal(profile.isResidential, false);
      for (const key of ["countryCode", "latitude", "longitude", "geo_sources", "history", "rdns", "intelligence", "asOrganization"])
        assert.equal(profile[key], undefined);
    },
  );
});

test("missing, invalid or unknown public health fields never become safe/zero", () => {
  const profile = normalizePublicHealth({
    ip: "8.8.8.8",
    score: null,
    status: "unknown",
    country: null,
    asn: null,
    flags: { vpn: null, proxy: "false", tor: 0, datacenter: false },
  }, "8.8.8.8");
  assert.equal(profile.health_score, undefined);
  assert.equal(profile.health_status, "unknown");
  assert.equal(profile.country, undefined);
  assert.equal(profile.asn, undefined);
  assert.equal(profile.is_vpn, undefined);
  assert.equal(profile.is_proxy, undefined);
  assert.equal(profile.is_tor, undefined);
  assert.equal(profile.is_datacenter, false);
  for (const score of [-1, 101, "99"])
    assert.equal(normalizePublicHealth({ ...fixture, score }, "8.8.8.8").health_score, undefined);
  assert.throws(() => normalizePublicHealth({ ...fixture, ip: "1.1.1.1" }, "8.8.8.8"), { status: 502 });
  assert.throws(() => normalizePublicHealth({ ip: "8.8.8.8" }, "8.8.8.8"), { status: 502 });
});

test("IPv6 public health target and returned IPv6 are normalized", async () => {
  const ip = "2606:4700:4700::1111";
  await withFetch(
    async (url) => {
      assert.equal(new URL(url).searchParams.get("ip"), ip);
      return Response.json({ ...fixture, ip: "2606:4700:4700:0:0:0:0:1111" });
    },
    async () => assert.equal((await ipProfile(ip, {})).ip, ip),
  );
});

test("explicit partner configuration preserves the full response and origin", async () => {
  await withFetch(
    async (url, init) => {
      assert.equal(url, "https://api.ipbot.net/api/ip/profile/8.8.8.8");
      assert.equal(init.headers.Origin, "https://authorized.example");
      return Response.json({ ip: "8.8.8.8", trust_score: 97, history: [] });
    },
    async () => {
      const full = await ipProfile("8.8.8.8", { IPBOT_ORIGIN: "https://authorized.example" });
      assert.equal(full._one_ip_source, undefined);
      assert.equal(full.trust_score, 97);
      assert.deepEqual(full.history, []);
    },
  );
});

test("valid Retry-After dates and seconds produce a conservative deadline", () => {
  const now = Date.parse("2026-12-16T15:00:00Z");
  assert.equal(publicHealthRetryAfter("120", now), now + 120_000);
  assert.equal(publicHealthRetryAfter("Wed, 16 Dec 2026 15:03:00 GMT", now), now + 180_000);
  for (const value of [null, "bad", "1", "Wed, 16 Dec 2026 14:00:00 GMT"])
    assert.equal(publicHealthRetryAfter(value, now), now + 60_000);
});

test("429 respects Retry-After across targets and does not call another endpoint", async () => {
  const env = { IPBOT_API_URL: "https://rate-limit.example" };
  let calls = 0;
  await withFetch(
    async (url) => {
      calls++;
      assert.equal(url, "https://rate-limit.example/api/ip/health?ip=8.8.8.8");
      return Response.json({}, { status: 429, headers: { "Retry-After": "120" } });
    },
    async () => {
      const limited = (error) => error.status === 429 && error.retryAfter >= 119;
      await assert.rejects(() => ipProfile("8.8.8.8", env), limited);
      await assert.rejects(() => ipProfile("1.1.1.1", env), limited);
      assert.equal(calls, 1);
    },
  );
});

test("simultaneous identical lookup suppresses duplicate request-owned network I/O", async () => {
  const env = { IPBOT_API_URL: "https://singleflight.example" };
  let release;
  let calls = 0;
  await withFetch(
    async () => {
      calls++;
      return await new Promise((resolve) => { release = resolve; });
    },
    async () => {
      const first = ipProfile("8.8.8.8", env);
      try {
        await assert.rejects(() => ipProfile("8.8.8.8", env), { status: 429, retryAfter: 2 });
        assert.equal(calls, 1);
      } finally {
        release(Response.json(fixture));
        await first;
      }
    },
  );
});

test("malformed upstream health result or forbidden response is not a success", async () => {
  const env = { IPBOT_API_URL: "https://invalid-response.example" };
  let calls = 0;
  await withFetch(
    async () => {
      calls++;
      return calls === 1 ? Response.json({ ip: "1.1.1.1", score: 99 })
        : Response.json({}, { status: 403 });
    },
    async () => {
      await assert.rejects(() => ipProfile("8.8.8.8", env), { status: 502 });
      await assert.rejects(() => ipProfile("8.8.8.8", env), { status: 502 });
      assert.equal(calls, 2);
    },
  );
});

test("authorized profile returning 429 is not retried through public health", async () => {
  const calls = [];
  await withFetch(
    async (url) => {
      calls.push(url);
      return Response.json({}, { status: 429 });
    },
    async () => {
      await assert.rejects(
        () => ipProfile("8.8.8.8", { IPBOT_ORIGIN: "https://authorized.example" }),
        { status: 429 },
      );
      assert.deepEqual(calls, ["https://api.ipbot.net/api/ip/profile/8.8.8.8"]);
    },
  );
});
