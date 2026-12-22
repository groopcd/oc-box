---
name: WordPress and Editorial Publication
description: Apply WordPress layout defaults (featured cover image and inline Gutenberg image blocks) and companion LinkedIn editorial guidelines when drafting or publishing release articles.
---

# WordPress and editorial publication

**Mandatory approval gate (unless explicitly pre-authorized):** Always present
the full preview and obtain explicit user approval before publishing or updating
any WordPress post, LinkedIn article/post, or Buffer release announcement. If
the user explicitly authorizes publication up front (for example, *"draft and
publish when ready"*), proceed without re-asking for the covered channel(s)
while still applying every layout, portability, and accuracy rule below.

Use this skill when drafting, formatting, or publishing WordPress release or
editorial articles, or preparing companion LinkedIn posts for oc-box.

## WordPress layout defaults

Every WordPress release or editorial article must follow these layout defaults:

1. **Mandatory featured title image:**
   - Upload and attach a dedicated cover image via `featured_media` (for
     example, a `1500×650` editorial cover matching the series style).
   - Never omit `featured_media`.
   - Do not duplicate the cover image inside the article body when the theme
     renders it in the post header.

2. **Inline body images (never floating):**
   - Keep every body image inline in the centered article flow, never floating
     in a sticky side rail.
   - On the default `single` template, `scroll-story.js` pulls any direct-child
     `.wp-block-image` block followed by text into a floating sticky panel.
   - Wrap every body `<!-- wp:image -->` block inside a Gutenberg constrained
     group with `"linkDestination":"media"` so the image stays inline, remains
     clickable for full resolution, and keeps the featured title image
     uncropped:

     ```html
     <!-- wp:group {"layout":{"type":"constrained"}} -->
     <div class="wp-block-group">
     <!-- wp:image {"id":123,"linkDestination":"media"} -->
     <figure class="wp-block-image"><a href="https://example.invalid/image.png"><img src="https://example.invalid/image.png" alt="Description" /></a></figure>
     <!-- /wp:image -->
     </div>
     <!-- /wp:group -->
     ```

## Companion LinkedIn and public-copy rules

- **Social media is off by default:** Do not post, preview or generate social
  content unless the user explicitly asks. Before publishing a WordPress post,
  make sure it will not be auto-shared to social networks.
- **Release announcements via Buffer:** Follow `docs/release-announcements.md`.
  Publication runs a LinkedIn step only when `run_linkedin` is selected, and
  devel only previews. Show the full preview copy and rendered card and obtain
  explicit approval before posting (unless explicitly pre-authorized by the user).
- **Standalone LinkedIn articles / PDF carousels:** Follow
  `docs/linkedin-editorial.md`. Keep editorial workflows separate from release
  tags and Studio publication runs.
- **Public portability and honesty:** Use example project paths and synthetic
  session IDs, never local user paths, private evidence paths, or credentials.
  State validation boundaries and experimental limitations accurately.
