import assert from "node:assert/strict";
import test from "node:test";
import { buildRequest, fetchReleaseSnapshot, latestRelease, newerRelease } from "../src/release-notes.mjs";

const api = "https://api.github.com/repos/groopcd/oc-box/releases";

function release(tag, overrides = {}) {
  return {
    tag_name: tag,
    name: `oc-box ${tag}`,
    body: "Synthetic release notes",
    draft: false,
    prerelease: tag.endsWith(".dev0"),
    immutable: true,
    published_at: "2026-12-17T15:00:00Z",
    ...overrides,
  };
}

function catalog({
  stable = release("v2.0.94"),
  development = [release("v2.1.66.dev0")],
  tags = {},
  pages = [[stable, ...development]],
} = {}) {
  return async (url, options) => {
    assert.ok(url.startsWith(api));
    assert.equal(options.credentials, "omit");
    assert.equal(options.redirect, "error");
    const path = url.slice(api.length);
    if (path === "/latest") return Response.json(stable);
    if (path === "?per_page=30&page=1") return Response.json(development);
    const page = /^\?per_page=100&page=([0-9]+)$/.exec(path);
    if (page) return Response.json(pages[Number(page[1]) - 1] ?? []);
    if (path.startsWith("/tags/")) return Response.json(tags[path.slice(6)] ?? null);
    assert.fail(`Unexpected release URL suffix: ${path}`);
  };
}

test("only public immutable releases with the right tag and channel appear", async () => {
  const notes = await fetchReleaseSnapshot("", catalog({ development: [
    release("v2.1.1.dev0"),
    release("v2.1.10.dev0"),
    release("v2.1.11.dev0", { draft: true }),
    release("v2.1.12.dev0", { immutable: false }),
    release("v2.1.13.dev0", { prerelease: false }),
    release("v2.2.14.dev0"),
    release("v2.1.15.dev0\n"),
  ] }));
  assert.equal(notes.stable.tag_name, "v2.0.94");
  assert.equal(notes.devel.tag_name, "v2.1.10.dev0");
});

test("a verified published tag bridges a stale list for either channel", async () => {
  for (const [channel, tag] of [["stable", "v2.0.96"], ["devel", "v2.1.68.dev0"]]) {
    const notes = await fetchReleaseSnapshot(tag, catalog({ tags: { [tag]: release(tag) } }));
    assert.equal(notes[channel].tag_name, tag);
  }
});

test("the Pages snapshot considers releases beyond the first page", async () => {
  const first = Array.from({ length: 100 }, (_, index) => release(`v2.1.${index}.dev0`));
  const notes = await fetchReleaseSnapshot("", catalog({ pages: [
    first,
    [release("v2.1.105.dev0"), release("v2.0.96")],
  ] }));
  assert.equal(notes.devel.tag_name, "v2.1.105.dev0");
  assert.equal(notes.stable.tag_name, "v2.0.96");
});

test("an older dispatch or live response cannot downgrade the snapshot", async () => {
  const prior = "v2.1.65.dev0";
  const notes = await fetchReleaseSnapshot(prior, catalog({ tags: { [prior]: release(prior) } }));
  const live = await latestRelease("devel", catalog({ development: [release(prior)] }));
  assert.equal(notes.devel.tag_name, "v2.1.66.dev0");
  assert.equal(newerRelease(notes.devel, live), notes.devel);
});

test("Pages waits for a verified public tag and fails before deploying unverified notes", async () => {
  const tag = "v2.0.96";
  let retries = 0;
  const pause = async () => { retries++; };
  await assert.rejects(
    fetchReleaseSnapshot(tag, catalog({ tags: { [tag]: release(tag, { draft: true }) } }), pause),
    /Could not verify the public release notes/,
  );
  assert.equal(retries, 3);

  retries = 0;
  const request = (...args) => catalog({ tags: retries > 0 ? { [tag]: release(tag) } : {} })(...args);
  const notes = await fetchReleaseSnapshot(tag, request, pause);
  assert.equal(retries, 1);
  assert.equal(notes.stable.tag_name, tag);
  await assert.rejects(
    fetchReleaseSnapshot("v2.0.96.dev0", () => assert.fail("Requested invalid tag")),
    /Invalid changelog release tag/,
  );
});

test("the build token goes only to this repository's release API", async () => {
  const sent = [];
  const logged = [];
  const answer = async (url, options) => {
    sent.push(options.headers.Authorization);
    return new Response("[]", { status: url.endsWith("/latest") ? 403 : 200, headers: { "x-ratelimit-remaining": "0" } });
  };
  const options = { headers: { Accept: "application/vnd.github+json" } };
  const request = buildRequest("synthetic-token", answer, (line) => logged.push(line));
  await request(`${api}?per_page=100&page=1`, options);
  await request(`${api}/latest`, options);
  await request(`${api}-elsewhere/latest`, options);
  await request("https://example.invalid/releases", options);
  await buildRequest(undefined, answer, () => {})(`${api}/latest`, options);
  assert.deepEqual(sent, ["Bearer synthetic-token", "Bearer synthetic-token", undefined, undefined, undefined]);
  assert.equal(options.headers.Authorization, undefined);
  assert.equal(logged[0], "Release API answered 403 (requests left: 0)");
  assert.ok(logged.every((line) => !line.includes("synthetic-token")));
});
