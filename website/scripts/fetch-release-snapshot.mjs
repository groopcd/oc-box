// Runs alone, before the site build, so that the token is never in the
// environment of the site's dependencies.
import { writeFile } from "node:fs/promises";
import { buildRequest, fetchReleaseSnapshot } from "../src/release-notes.mjs";

const notes = await fetchReleaseSnapshot(
  process.env.OC_BOX_CHANGELOG_RELEASE,
  buildRequest(process.env.OC_BOX_CHANGELOG_TOKEN),
);
await writeFile(process.argv[2], JSON.stringify(notes));
