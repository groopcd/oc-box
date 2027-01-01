const releaseApi = "https://api.github.com/repos/groopcd/oc-box/releases";
export const releasePage = "https://github.com/groopcd/oc-box/releases/tag/";
const tagPattern = /^v(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,8})(\.dev0)?$/;

function tagVersion(tag) {
  const match = typeof tag === "string" && tagPattern.exec(tag);
  if (!match || match[0] !== tag) return null;
  const order = match.slice(1, 4).map(Number);
  const prerelease = Boolean(match[4]);
  if (order[1] % 2 !== Number(prerelease)) return null;
  return { order, channel: prerelease ? "devel" : "stable" };
}

function releaseNote(release, channel) {
  const version = tagVersion(release?.tag_name);
  if (!version || version.channel !== channel || release.draft !== false ||
      release.prerelease !== (channel === "devel") || release.immutable !== true ||
      typeof release.published_at !== "string" || !Number.isFinite(Date.parse(release.published_at))) return null;
  return {
    tag_name: release.tag_name,
    order: version.order,
    name: typeof release.name === "string" && release.name.trim() ? release.name.slice(0, 250) : release.tag_name,
    published_at: release.published_at,
    body: typeof release.body === "string" ? release.body.slice(0, 32_000) : "",
  };
}

export function newerRelease(current, candidate) {
  if (!current) return candidate;
  if (!candidate) return current;
  for (let index = 0; index < current.order.length; index++) {
    if (candidate.order[index] > current.order[index]) return candidate;
    if (candidate.order[index] < current.order[index]) return current;
  }
  return candidate;
}

// For the site build only: a visitor's browser is never given a token.
export function buildRequest(token, request = fetch, log = console.error) {
  return async (url, options) => {
    const trusted = url.startsWith(`${releaseApi}?`) || url.startsWith(`${releaseApi}/`);
    const headers = token && trusted
      ? { ...options.headers, Authorization: `Bearer ${token}` }
      : options.headers;
    const response = await request(url, { ...options, headers });
    if (!response.ok) {
      const left = response.headers.get("x-ratelimit-remaining");
      log(`Release API answered ${response.status} (requests left: ${left})`);
    }
    return response;
  };
}

async function fetchReleases(path, request) {
  const response = await request(`${releaseApi}${path}`, {
    credentials: "omit",
    redirect: "error",
    referrerPolicy: "no-referrer",
    cache: "no-store",
    signal: AbortSignal.timeout(6000),
    headers: { Accept: "application/vnd.github+json" },
  });
  if (!response.ok) throw new Error("Release notes unavailable");
  return response.json();
}

export async function latestRelease(channel, request = fetch) {
  if (channel === "stable") {
    return releaseNote(await fetchReleases("/latest", request), channel);
  }
  for (let page = 1; page <= 4; page++) {
    const releases = await fetchReleases(`?per_page=30&page=${page}`, request);
    if (!Array.isArray(releases) || releases.length > 30) return null;
    const latest = releases.reduce(
      (chosen, release) => newerRelease(chosen, releaseNote(release, channel)), null,
    );
    if (latest || releases.length < 30) return latest;
  }
  return null;
}

async function releaseInventory(request) {
  const notes = { stable: null, devel: null };
  // Match the publisher's bounded, version-ordered catalogue, not GitHub's
  // manually selected /latest entry or the creation order of old drafts.
  for (let page = 1; page <= 10; page++) {
    const records = await fetchReleases(`?per_page=100&page=${page}`, request);
    if (!Array.isArray(records) || records.length > 100) break;
    for (const release of records) {
      const version = tagVersion(release?.tag_name);
      if (!version) continue;
      const channel = version.channel;
      notes[channel] = newerRelease(notes[channel], releaseNote(release, channel));
    }
    if (records.length < 100) return notes;
  }
  throw new Error("Release catalogue unavailable");
}

export async function fetchReleaseSnapshot(
  expectedTag = "", request = fetch,
  pause = () => new Promise((resolve) => setTimeout(resolve, 2000)),
) {
  const expected = tagVersion(expectedTag);
  if (expectedTag && !expected) throw new Error("Invalid changelog release tag");

  for (let attempt = 0; attempt < 4; attempt++) {
    try {
      const [notes, published] = await Promise.all([
        releaseInventory(request),
        expected ? fetchReleases(`/tags/${expectedTag}`, request) : null,
      ]);
      if (expected) {
        const note = releaseNote(published, expected.channel);
        if (note?.tag_name !== expectedTag) throw new Error("Release is not public");
        notes[expected.channel] = newerRelease(notes[expected.channel], note);
      }
      if (notes.stable && notes.devel) return notes;
    } catch { /* Retry temporary API failure without exposing the response. */ }
    if (attempt < 3) await pause();
  }
  throw new Error("Could not verify the public release notes for the Pages build");
}
