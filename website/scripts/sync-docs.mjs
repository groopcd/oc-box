import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const siteRoot = path.resolve(__dirname, "..");
const repoRoot = path.resolve(siteRoot, "..");
const srcDocs = path.join(repoRoot, "docs");
const outDocs = path.join(siteRoot, "src", "content", "docs", "docs");
const outAssets = path.join(siteRoot, "public", "assets");
const outPublic = path.join(siteRoot, "public");
const srcAssets = path.join(siteRoot, "src", "assets");

const rawBase = process.env.SITE_BASE !== undefined ? process.env.SITE_BASE : "";
const basePrefix = rawBase === "" || rawBase === "/" ? "" : "/" + rawBase.replace(/^\/+|\/+$/g, "");

const EXCLUDE_DIRS = new Set(["mockups", "plans", "assets"]);

function cleanDir(dir) {
  fs.rmSync(dir, { recursive: true, force: true });
  fs.mkdirSync(dir, { recursive: true });
}

function copyTree(from, to, filter = () => true) {
  fs.mkdirSync(to, { recursive: true });
  for (const entry of fs.readdirSync(from, { withFileTypes: true })) {
    const src = path.join(from, entry.name);
    const dst = path.join(to, entry.name);
    if (!filter(entry, src)) continue;
    if (entry.isDirectory()) {
      copyTree(src, dst, filter);
    } else if (entry.isFile()) {
      fs.copyFileSync(src, dst);
    }
  }
}

function slugifyRel(relPosix) {
  // Normalize filenames to Starlight-friendly slugs (matching sidebar config).
  let p = relPosix.replace(/\.md$/i, "");
  if (p === "README") return "index";
  if (p.endsWith("/README")) p = p.slice(0, -"/README".length) + "/index";
  // Strip dots inside versioned release filenames (1.8-1.9 -> 18-19, 2.0-2.1 -> 20-21)
  // because Astro/Starlight drops dots when generating default content slugs.
  return p
    .split("/")
    .map((seg) => seg.replace(/\./g, ""))
    .join("/");
}

function extractTitle(md, fallback) {
  const m = md.match(/^#\s+(.+)$/m);
  if (!m) return fallback;
  return m[1].replace(/`/g, "").replace(/\[([^\]]+)\]\([^)]+\)/g, "$1").trim();
}

function yamlString(str) {
  return JSON.stringify(str);
}

function stripLeadingH1(md) {
  return md.replace(/^#\s+.+\r?\n+/, "");
}

function rewriteLinks(md, relFilePosix) {
  const fromDir = path.posix.dirname(relFilePosix);

  return md.replace(/(!?\[[^\]]*\]\()([^)\s]+)([^)]*\))/g, (full, pre, rawUrl, post) => {
    if (/^(?:https?:|mailto:|#|data:)/i.test(rawUrl)) return full;
    const [urlPath, hash] = rawUrl.split("#");
    const suffix = hash ? "#" + hash : "";

    // Image or asset references -> served from public/assets/...
    if (/\.(?:png|svg|webp|jpe?g|gif)$/i.test(urlPath)) {
      const resolved = path.posix.normalize(path.posix.join(fromDir, urlPath));
      const assetIdx = resolved.indexOf("assets/");
      if (assetIdx !== -1) {
        return `${pre}${basePrefix}/${resolved.slice(assetIdx)}${suffix}${post}`;
      }
      return full;
    }

    // Markdown references -> map to Starlight routes under `${basePrefix}/docs/...`
    if (/\.md$/i.test(urlPath)) {
      const resolved = path.posix.normalize(path.posix.join(fromDir, urlPath));
      if (resolved === "../README.md" || resolved === "../../README.md") {
        return `${pre}${basePrefix}/${suffix}${post}`;
      }
      if (resolved.endsWith("SECURITY.md")) {
        return `${pre}${basePrefix}/docs/security/${suffix}${post}`;
      }
      if (resolved.endsWith("CONTRIBUTING.md")) {
        return `${pre}${basePrefix}/docs/contributing/${suffix}${post}`;
      }
      if (resolved.startsWith("..") || resolved.startsWith("mockups/") || resolved.startsWith("plans/")) {
        const repoRel = resolved.startsWith("..")
          ? path.posix.normalize(path.posix.join("docs", resolved))
          : path.posix.join("docs", resolved);
        return `${pre}https://github.com/groopcd/oc-box/blob/master/${repoRel}${suffix}${post}`;
      }
      const slug = slugifyRel(resolved);
      const route = slug === "index"
        ? `${basePrefix}/docs/`
        : slug.endsWith("/index")
          ? `${basePrefix}/docs/${slug.slice(0, -"/index".length)}/`
          : `${basePrefix}/docs/${slug}/`;
      return `${pre}${route}${suffix}${post}`;
    }

    // Repository files like LICENSE, NOTICE, mockups/
    if (urlPath.startsWith("..")) {
      const repoRel = path.posix.normalize(path.posix.join("docs", urlPath));
      return `${pre}https://github.com/groopcd/oc-box/blob/master/${repoRel}${suffix}${post}`;
    }

    return full;
  });
}

function writeDoc(srcPath, relPosix, fallbackTitle, extraRewrite = null) {
  let raw = fs.readFileSync(srcPath, "utf8");
  const title = extractTitle(raw, fallbackTitle);
  raw = stripLeadingH1(raw);
  if (extraRewrite) raw = extraRewrite(raw);
  raw = rewriteLinks(raw, relPosix);

  const outRel = slugifyRel(relPosix) + ".md";
  const dstPath = path.join(outDocs, outRel);
  fs.mkdirSync(path.dirname(dstPath), { recursive: true });
  const frontmatter = `---\ntitle: ${yamlString(title)}\n---\n\n`;
  fs.writeFileSync(dstPath, frontmatter + raw, "utf8");
}

cleanDir(outDocs);
cleanDir(outAssets);
fs.mkdirSync(srcAssets, { recursive: true });

// 1. Copy brand mark SVG/PNG
for (const name of ["oc-box-mark.svg", "oc-box-mark.png"]) {
  const src = path.join(repoRoot, "src", "oc_box", name);
  if (fs.existsSync(src)) {
    fs.copyFileSync(src, path.join(outPublic, name));
    fs.copyFileSync(src, path.join(srcAssets, name));
  }
}

// 2. Copy all documentation PNG/SVG/PDF assets (readme-*, tui/*, web/*, opencode/*, economics/*)
copyTree(
  path.join(srcDocs, "assets"),
  outAssets,
  (entry) => entry.isDirectory() || /\.(?:png|svg|webp|jpe?g|pdf)$/i.test(entry.name),
);

// 3. Walk docs/**/*.md (skipping excluded directories and raw asset READMEs)
function walkDocs(dir) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (EXCLUDE_DIRS.has(entry.name)) continue;
      walkDocs(full);
    } else if (entry.isFile() && entry.name.endsWith(".md")) {
      const relPosix = path.relative(srcDocs, full).split(path.sep).join("/");
      writeDoc(full, relPosix, entry.name.replace(/\.md$/, ""));
    }
  }
}
walkDocs(srcDocs);

// 4. Stage root SECURITY.md and CONTRIBUTING.md cleanly under /docs/
for (const [rootFile, outName, fallback] of [
  ["SECURITY.md", "security.md", "Security and Trust Boundaries"],
  ["CONTRIBUTING.md", "contributing.md", "Contributing to oc-box"],
]) {
  writeDoc(
    path.join(repoRoot, rootFile),
    outName,
    fallback,
    (text) => text.replace(/\((?:\.\/)?docs\/([^)]+)\)/g, "($1)"),
  );
}

console.log(`Synced docs -> ${outDocs} and assets -> ${outAssets} (base="${basePrefix || "/"}")`);
