import { defineConfig } from "astro/config";
import starlight from "@astrojs/starlight";

const site = (process.env.SITE_URL || "https://oc-box.org").replace(/\/+$/, "");
const rawBase = process.env.SITE_BASE !== undefined ? process.env.SITE_BASE : "";
const base = rawBase === "" || rawBase === "/" ? "/" : "/" + rawBase.replace(/^\/+|\/+$/g, "");

export default defineConfig({
  site,
  base,
  trailingSlash: "ignore",
  integrations: [
    starlight({
      title: "oc-box",
      description:
        "Persistent rootless Podman development environments for unmodified OpenCode — with Live 3-Pane Web Studio, Encrypted Vault, and Textual TUI.",
      favicon: "/oc-box-mark.svg",
      head: [
        {
          tag: "meta",
          attrs: {
            name: "referrer",
            content: "strict-origin-when-cross-origin",
          },
        },
      ],
      logo: {
        src: "./src/assets/oc-box-mark.svg",
        alt: "oc-box cube mark",
      },
      social: [
        {
          icon: "github",
          label: "GitHub",
          href: "https://github.com/groopcd/oc-box",
        },
      ],
      editLink: {
        baseUrl: "https://github.com/groopcd/oc-box/edit/master/",
      },
      customCss: ["./src/styles/oc-box.css"],
      sidebar: [
        {
          label: "Start Here",
          items: [
            { label: "Documentation Hub", slug: "docs" },
            { label: "Installation", slug: "docs/installation" },
            { label: "Getting Started", slug: "docs/getting-started" },
            { label: "Update Channels (2.0 / 2.1)", slug: "docs/update-channels" },
          ],
        },
        {
          label: "Task Guides",
          items: [
            { label: "Workspaces & History Sync", slug: "docs/guides/workspaces" },
            { label: "Web Studio, TUI & Shell", slug: "docs/guides/clients" },
            { label: "Credentials & Vault", slug: "docs/guides/credentials" },
            { label: "Host Files & Attachments", slug: "docs/guides/host-files" },
            { label: "Backups & Restore", slug: "docs/guides/backups" },
            { label: "Host Plugin Migration", slug: "docs/host-plugins" },
          ],
        },
        {
          label: "Reference",
          items: [
            { label: "Live Web Studio Tour", slug: "docs/web-studio" },
            { label: "Textual Dashboard (TUI)", slug: "docs/tui" },
            { label: "CLI Reference", slug: "docs/cli" },
            { label: "Browser Web Shell Contract", slug: "docs/web-shell" },
            { label: "OpenCode 2.x Compatibility", slug: "docs/opencode-2" },
            { label: "Core Concepts", slug: "docs/concepts" },
            { label: "UI State Reporting", slug: "docs/ui-state" },
            { label: "Architecture Invariants", slug: "docs/architecture-invariants" },
          ],
        },
        {
          label: "Releases & Trust",
          items: [
            { label: "Changelog", slug: "changelog" },
            { label: "Stable 2.0 & Devel 2.1", slug: "docs/releases/20-21" },
            { label: "Engineering Economics (2.0)", slug: "engineering-economics" },
            { label: "Releases Overview", slug: "docs/releases" },
            { label: "Historical 1.8 & 1.9", slug: "docs/releases/18-19" },
            { label: "Historical 1.7", slug: "docs/releases/17" },
            { label: "Project Status", slug: "docs/project-status" },
            { label: "Testing Strategy", slug: "docs/testing" },
            { label: "Security & Trust Boundaries", slug: "docs/security" },
            { label: "Contributing", slug: "docs/contributing" },
          ],
        },
        {
          label: "Legacy 1.x",
          collapsed: true,
          items: [{ label: "Legacy OpenCode 1.x Guide", slug: "docs/legacy" }],
        },
      ],
    }),
  ],
});
