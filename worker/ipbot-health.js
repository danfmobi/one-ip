import { boundedJson, HttpError, publicIp } from "./http.js";

const MIN_RETRY_SECONDS = 60;
const MAX_LOCAL_IN_FLIGHT = 16;
const inFlight = new Map();
const cooldowns = new Map();

const object = (value) =>
  value !== null && typeof value === "object" && !Array.isArray(value)
    ? value
    : {};
const text = (value) =>
  typeof value === "string" && value.trim()
    ? value.trim().slice(0, 256)
    : undefined;
const numberAsn = (value) =>
  Number.isInteger(value) && value > 0 && value <= 4294967295
    ? value
    : undefined;

// The API documents nullable boolean flags. Unknown is not false.
const flag = (value) => (typeof value === "boolean" ? value : undefined);

function sameIp(value, ip) {
  try {
    return publicIp(value) === ip;
  } catch {
    return false;
  }
}

/**
 * Normalize the publicly documented /api/ip/health response. Its health score
 * is not assumed to be equivalent to the partner-only trust_score. The public
 * API documents nullable fields; unsupported or missing data stays unknown.
 * Location/ASN are mapped only when explicit, typed values are supplied.
 */
export function normalizePublicHealth(data, ip) {
  if (!sameIp(data?.ip, ip))
    throw new HttpError(502, "IP 数据源返回的地址不匹配");
  const flags = object(data.flags);
  if (!("score" in data) && !("status" in data) && !("flags" in data))
    throw new HttpError(502, "公开 IP 健康接口未返回有效结果");

  const score = data.score;
  const health_score =
    typeof score === "number" &&
    Number.isFinite(score) &&
    score >= 0 &&
    score <= 100
      ? score
      : undefined;
  const health_status = ["good", "moderate", "poor", "unknown"].includes(
    data.status,
  )
    ? data.status
    : undefined;
  const checkedAt =
    typeof data.checked_at === "string" &&
    Number.isFinite(Date.parse(data.checked_at))
      ? data.checked_at
      : undefined;

  return {
    ip,
    _one_ip_source: "public-health",
    _one_ip_checked_at: checkedAt,
    health_score,
    health_status,
    country: text(data.country),
    region: text(data.region),
    city: text(data.city),
    asn: numberAsn(data.asn),
    isp: text(data.isp),
    is_vpn: flag(flags.vpn),
    is_proxy: flag(flags.proxy),
    is_tor: flag(flags.tor),
    is_abuser: flag(flags.abuser),
    is_crawler: flag(flags.crawler),
    is_datacenter: flag(flags.datacenter),
    is_mobile: flag(flags.mobile),
    isResidential: flag(flags.residential),
  };
}

/** Honor valid numeric and HTTP-date Retry-After values, otherwise cool down. */
export function publicHealthRetryAfter(value, now = Date.now()) {
  const seconds =
    typeof value === "string" && /^\d+$/.test(value.trim())
      ? Number(value.trim())
      : undefined;
  let retryAt = Number.isFinite(seconds)
    ? now + seconds * 1000
    : typeof value === "string" && value.trim()
      ? Date.parse(value)
      : NaN;
  // Keep arithmetic within safe integer bounds; never round a valid wait down.
  if (retryAt === Infinity) retryAt = Number.MAX_SAFE_INTEGER;
  return Number.isFinite(retryAt) && retryAt >= now
    ? Math.min(
        Number.MAX_SAFE_INTEGER,
        Math.max(now + MIN_RETRY_SECONDS * 1000, retryAt),
      )
    : now + MIN_RETRY_SECONDS * 1000;
}

function limitingError(retryAt) {
  const error = new HttpError(429, "外部数据源限流，请稍后重试");
  error.retryAfter = Math.max(1, Math.ceil((retryAt - Date.now()) / 1000));
  return error;
}

async function fetchPublicHealth(ip, apiBase) {
  const url = `${apiBase}/api/ip/health?ip=${encodeURIComponent(ip)}`;
  let response;
  try {
    response = await fetch(url, {
      // A normal server-to-server public API request: no borrowed Origin.
      headers: { Accept: "application/json" },
      redirect: "manual",
      signal: AbortSignal.timeout(10_000),
    });
  } catch {
    throw new HttpError(502, "公开 IP 健康接口连接失败或超时");
  }
  if (response.status === 429) {
    const retryAt = publicHealthRetryAfter(response.headers.get("Retry-After"));
    cooldowns.set(apiBase, retryAt);
    await response.body?.cancel().catch(() => {});
    throw limitingError(retryAt);
  }
  if (!response.ok) {
    await response.body?.cancel().catch(() => {});
    throw new HttpError(502, `公开 IP 健康接口暂不可用 (${response.status})`);
  }
  return normalizePublicHealth(await boundedJson(response, 64_000), ip);
}

/**
 * Per-warm-instance cooldown is best effort rather than a global quota. The
 * Worker edge cache handles repeated successful lookups. Suppress simultaneous
 * identical requests instead of sharing request-owned I/O between invocations.
 */
export async function publicHealthProfile(ip, apiBase) {
  const now = Date.now();
  for (const [base, retryAt] of cooldowns)
    if (retryAt <= now) cooldowns.delete(base);
  const retryAt = cooldowns.get(apiBase);
  if (retryAt) throw limitingError(retryAt);
  const key = `${apiBase}/${ip}`;
  if (inFlight.has(key) || inFlight.size >= MAX_LOCAL_IN_FLIGHT) {
    const error = new HttpError(429, "相同查询正在处理，请稍后重试");
    error.retryAfter = 2;
    throw error;
  }
  // Do not leak a promise holding request-owned I/O across Worker invocations.
  inFlight.set(key, true);
  try {
    return await fetchPublicHealth(ip, apiBase);
  } finally {
    inFlight.delete(key);
  }
}
