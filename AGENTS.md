# Tools Frontend & Sync Guide (`sagarsharma-tools`)

Extends global `AGENTS.md`. Paired with `D:\sagarsharma-website\website` when working on `/tools`.

## Rules
- **Shared shell consistency:** All `/tools` pages must inherit the exact header, single-button theme toggle, crisp neutral light/dark palette, and footer conventions from `website`.
- **External-link arrow scoping:** Scope `↗` indicators strictly inside `main` content links; never match `header`, `nav`, or icon buttons.
- **High-clarity diagnostic density:** Keep tool inputs, DNS/SPF/DKIM outputs, and Sign-in Log tables clean, aligned, scannable, and high-contrast—prioritizing readable data over excessive card padding.
- **No overlapping chrome:** Ensure tables and result panels have clean horizontal/vertical handling on `1280×800` and `1366×768` laptops with zero floating UI covering results.
- **Verification:** Run any offline regression checks in this repo, sync/build inside `website`, and visually verify affected `/tools/*` routes via Playwright MCP in both light and dark mode before committing.