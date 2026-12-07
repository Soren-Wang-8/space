# Soren's Digital Space

A quiet, architectural personal digital space built with **Astro 5** and Markdown Content Collections.

## Experience Flow

1. **Cover (`/`)** — Minimalist architectural doorway with soft daylight (`SOREN WANG`, `Somewhere ahead.`, subtle downward cue).
2. **Immersive Sky Portal (`/#sky`)** — Daylight sky canvas linking four landmarks to four spaces:
   - Cloud → **Life** (`/life`)
   - Distant airplane & contrail → **Project** (`/project`)
   - Tiny dragonfly → **Archive** (`/archive`)
   - Distant ivory-white door → **Private** (`/private`)
3. **Discreet Index (`/#index` & top navigation)** — Every room remains directly accessible at all times without needing to hunt for hidden entry points.

---

## How to Add, Edit, or Delete Content

All public content lives as plain Markdown files under `src/content/`. No layout code needs to be edited.

- **Life (`src/content/life/*.md`)**: Add a `.md` file with `title`, `date`, `location`, `album`, `caption`, and optional `image` path under `public/images/`.
- **Project (`src/content/projects/*.md`)**: Add a `.md` file with `title`, `year`, `status` (`Ongoing` | `Concluded` | `Experiment`), `summary`, `context`, `process`, `results`, and `reflection`.
- **Archive (`src/content/archive/*.md`)**: Add a `.md` file with `title`, `date`, `kind` (`Note` | `Thought` | `Excerpt` | `Link` | `Code`), `summary`, and optional `url` or `code`.

### Swapping Cover, Sky, or Life Photographs

Replace any image file inside `public/images/` (`cover-door.jpg`, `sky-portal.jpg`, `life-still.jpg`) with your own photograph, keeping the same filename (or update the path in the Markdown frontmatter).

---

## Activating True Privacy for `/private`

By design, this repository holds **zero private records** and **zero client-side password checks**.

To enable real privacy when deploying to **Cloudflare Pages** (\$0/month for personal use):

1. Switch Astro to hybrid/server output with `@astrojs/cloudflare` for the `/private` route.
2. In **Cloudflare Zero Trust → Access → Applications**, create a Self-Hosted policy protecting `yourdomain.pages.dev/private*` allowing only your own email/Passkey.
3. Store private records in private **Cloudflare D1** and private photos in **Cloudflare R2** (with public bucket access disabled).
4. Verify the signed `Cf-Access-Jwt-Assertion` header inside the server route (`src/lib/private-auth.ts`) before reading and returning private data.

---

## Local Commands

```bash
npm install
npm run dev     # Starts local preview at http://localhost:4321
npm run build   # Builds static production output to dist/
```
