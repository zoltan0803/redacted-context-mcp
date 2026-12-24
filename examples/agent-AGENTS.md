# Redacted Agent Workspace

This workspace intentionally does not contain private project context. Use the
`redacted_context` MCP server for all project context.

Prefer these MCP tools:

- `redctx_tree`
- `redctx_list`
- `redctx_read`
- `redctx_search`
- `redctx_stat`
- `redctx_retrieve`
- `redctx_bundle`
- `redctx_refresh_index` (after an `Unknown path id` error)
- `redctx_doctor`
- `redctx_github_repos`
- `redctx_github_list_issues`
- `redctx_github_read_issue`
- `redctx_github_search_issues`

Do not inspect the private source folder directly with shell commands, built-in
file tools, or ad-hoc scripts.

Carry opaque `@p_<id>` references between MCP calls instead of raw filenames.
For GitHub issue context, use only configured neutral repo aliases such as
`context`; do not ask for or print raw GitHub owner/repo names.
