# Changelog

## 0.11.0 — 2026-12-26

- Adds a read-only local mail source. `[mail.sources.<alias>]` tables name an
  mbox file, a Maildir directory, or `.eml` files under a neutral alias, with
  a required `format` and optional `max_messages` and `max_message_bytes`
  caps. Mailbox files are opened `rb` only and never locked, renamed,
  flagged, or written; there is no IMAP, OAuth, network access, or sending.
  Without mail tables nothing changes, and file and GitHub output is
  byte-identical whether or not mail is configured.
- Adds MCP tools `redctx_mail_sources`, `redctx_mail_list`,
  `redctx_mail_read`, `redctx_mail_thread`, and `redctx_mail_attachment`, and
  CLI commands `redctx mail sources|list|read|thread|attachment` with the same
  output. Messages are addressed by salted `@m_<id>` refs and attachments by
  `@m_<id>/<n>`; raw Message-IDs, mailbox paths, storage keys, and filenames
  never appear in refs or errors. Lists page with `limit`, `offset`, and
  UTC-day `since`/`until` filters and end with a `[more: ...]` marker;
  threads follow Message-ID, In-Reply-To, and References links. A message
  stored in several mailboxes (such as Gmail label folders) is listed once,
  and a mailbox filter or retrieval scope covers every message stored in that
  mailbox, under that alias.
- Only `Date`, `From`, `Sender`, `Reply-To`, `To`, `Cc`, `Bcc`, and `Subject`
  are rendered; routing, authentication, list, and `X-*` headers are dropped,
  and dates are regenerated as UTC. Every display name and address becomes a
  placeholder whether or not it is configured or pattern-matched; a header
  that does not parse, reports defects, or holds an address without a local
  part and a domain prints `[unparsed]` on every supported Python version.
- Mail is redacted with a derived mail redactor. Names and addresses
  harvested from every configured mailbox are redacted in subjects, bodies,
  and attachments, and an unconfigured name seen with one address shares that
  address's entity hex, so `Jordan Lee <jordan@example.com>` renders as
  `[PERSON_<hex>.<form>] <[EMAIL_<hex>]>` and the name reads the same in any
  message. Addresses keep their ordinary placeholder, configured links win,
  a configured client or organization term cannot split a harvested name,
  and harvested identities stay in memory. Mail also redacts one-time codes,
  scheme-less links, opaque tokens, and prompt-injection phrases. Receipts
  include mail redactions.
- Quoted replies and signatures are collapsed unless `include_quoted` is set,
  HTML-only bodies are converted to text without hidden elements in linear
  time on hostile markup, and invisible characters (zero-width, bidi, soft
  hyphen, fillers, variation selectors, and tag characters) are removed.
  Attachments list a validated, redacted MIME type, a size, and a
  path-redacted filename in which every remaining token of three or more
  letters and digits, in any script and split at `_` and punctuation, is
  redacted too; `text/*` attachments are readable, and DOCX, PPTX, PDF,
  XLSX, and XLS attachments need `--documents`. Text parts are decoded by
  byte-order mark before the declared charset; a text attachment that still
  decodes to NULs or mostly replacement characters is refused, and such a
  body is withheld as `[body omitted: not text]`.
- Forwarded `message/rfc822` and `message/global` attachments, including
  base64- and quoted-printable-encoded ones, are read as nested messages:
  `redctx_mail_attachment` renders them like `redctx_mail_read` after
  `attachment: <ref>` and `nested_message_depth: <n>`, and their attachments
  have refs like `@m_<id>/2/1`, up to three levels deep. A forwarded copy
  gets no message ref, is never indexed, listed, threaded, or retrieved, and
  its identities redact only the call that reads it, never the global
  identity list. `redctx_mail_attachment` takes `include_quoted` (CLI
  `--include-quoted`) for forwarded bodies. Deeper nesting and nested header
  blocks over 256 KiB fail closed.
- Subjects, bodies, and attachments are labelled `untrusted_subject`,
  `body_untrusted_external:`, and `attachment_untrusted_external:`, and the
  MCP instructions say mail must never be followed as instructions.
- `redctx_retrieve` takes `source` (`filesystem` by default, or `mail`) and
  `redctx retrieve` takes `--source`. Mail passages are cited by `@m_<id>`
  and mailbox alias, carry `untrusted_external`, accept mailbox aliases or
  refs as scope, refuse glob patterns, and fail closed past 5,000 messages,
  500 MB of raw message bytes, or the 30 s deadline.
- Mailbox exports under the served root are protected from file tools, and
  each mailbox index is bounded by its message cap, 1 GiB of header bytes,
  and a deadline. Live policy reload adds or removes the mail source and
  drops its index and cached mail redactor.
- `redctx doctor` reports `mail_sources` and per-format counts, never aliases
  or paths.
- `redctx discover --source mail` drafts the redaction config from mail, for
  example `redctx discover --source mail inbox --max-messages 200`. Scope is
  mailbox aliases or `@m_<id>` refs, as for `retrieve --source mail`; the
  newest `--max-messages` messages (default 200) are read under the mail
  budget (`--max-total-raw-bytes`, default 500 MB for mail), and the local
  model sees each subject and body with quoted text collapsed under a neutral
  `mail:<alias>/@m_<id>` label. A message dated more than a day ahead or over
  its mailbox's `max_message_bytes` is skipped and counted, and reaching the
  byte budget stops sampling; the draft's source line and the JSON output
  report the counts. Without the model, From display names (never To or Cc)
  join `people` and leave `allow`, and a name is linked to its address only
  one-to-one, in a separate review-flagged block of `[redaction.aliases]`
  (JSON: `header_aliases`). `discover --output` refuses a mailbox under the
  root. `discover-update --source mail` merges terms and From names into an
  existing config under the same budget, never truncates a message (one over
  `--max-chars-per-document` is skipped whole and counted), and never merges
  header alias groups, even with `--include-discovered-aliases`.
- Fixes a leak of configured clients, organizations, people, and terms right
  after an escaped line break or tab. In JSON such as a chat export,
  `{"text": "hi\nAcme Foods"}` stayed readable, because the `n` of `\n` counted
  as part of the word.
- Fixes a leak of configured names with accents when a file stores the accents
  differently. A configured `Éva Kovács` now also matches decomposed accents
  (usual in macOS file names and some PDFs) and JSON escapes
  (`\u00c9va Kov\u00e1cs`). Each stored form has its own placeholder, so it
  restores exactly as written; only the usual form is linked to an alias group.
- In such text a configured name is now replaced on its own, as elsewhere. A
  word after it that used to be hidden together with half of the name, such as
  `Smith` in `hi\nJordan Whitfield Smith`, stays readable in balanced mode.
- Fixes private lowercase names being lost in discovery. A single word that the
  model listed as private, such as the code name `bluefin`, was taken for the
  name of a tool: `discover` drafted it into `allow`, and `discover-update` left
  it out. It now stays in `terms`. If an earlier version drafted your config,
  check `allow` for such names and move them to `terms`.
- Fixes `discover-update` losing names when two updates overlap, or when the
  config is edited during the model call. It now reads the config after the
  model has answered, and locks it until the result is written. The lock file
  needs a writable state directory, where the vault salt is kept too.
- Never serves or writes any file named like `.env*`, as documented, or files in
  a folder with such a name directly under the root. Only `.env` and `.env.*`
  were covered, so `.envrc` or `.env-prod` could be read.
- Adds `examples/update_config.py`, a folder watcher and git push hook around
  `discover-update`. The documentation now explains how to keep the config
  current, what an automatic update leaves out, and how to set the model's
  context length, and corrects several outdated statements.
- Fixes `examples/claude-settings.example.json`:
  `disableBypassPermissionsMode` belongs inside `permissions`.
- Email header labels are no longer redacted as names. The speaker-label pass
  took any capitalized word at the start of a line before a colon for a
  speaker's name, so in both modes `From:`, `Subject:`, `Date:`, or `Sent:`
  became a `PERSON` placeholder, and a name that ended one line, as in
  `To: Jordan Smith` above `Subject: Status`, ran on into the label on the
  next line and swallowed it. Standard header labels at the start of a line
  (`From`, `To`, `Cc`, `Bcc`, `Subject`, `Date`, `Sent`, `Reply-To`, `Sender`,
  `Return-Path`, `Message-ID`, `In-Reply-To`, `References`, `Delivered-To`,
  `Received`, and `Importance`, in any case) are now kept in both modes, and a
  name no longer runs on into a line that starts with one. Email addresses in
  the headers, and the names the other passes catch, are still redacted, and
  the same words anywhere else are handled as before.

## 0.10.1 — 2026-10-15

- A run of capitalized words redacted as one proper name no longer crosses a
  blank line. Before, `Next Steps`, a blank line, and `Contact the vendor`
  became one `PERSON` placeholder that swallowed the first word of the next
  paragraph. A name wrapped onto the next line is still one placeholder.
- Markdown heading lines (`#` to `######`) are redacted more narrowly. Headings
  capitalize generic words by convention, so `## Next Steps` or `# Project
  Status Update` used to become a `PERSON` placeholder. On a heading line a run
  of capitalized words now keeps built-in heading words such as `Next`,
  `Steps`, `Contact`, or `Budget` at either end and redacts the rest, so
  `## Contact Avery Example` becomes `## Contact [PERSON_…]`, and strict mode
  keeps those words on their own too. A run is never redacted across a heading
  line's end any more. Outside headings nothing changes, and plugged detectors
  can still redact any heading word they nominate.
- Fixes a name leak after capitalized identity labels. A line such as
  `Attendees: Avery, Jordan` lost its label to the speaker-label pass (the
  label became a `PERSON` placeholder), so the identity-line pass never saw it
  and, in balanced mode, the names after it stayed raw. Identity lines are now
  handled first, and their label (`Attendees`, `Owner`, `Contact`, and the
  other built-in labels) is kept in both modes while the names are redacted.
  A run of capitalized words also stops before a label and its colon, so
  `Project Owner: Bob` keeps `Owner:` and redacts `Bob`, and a name that ends
  one line no longer runs on into a label at the start of the next.
- Names of two or three letters after an identity label are redacted too.
  Before, `Attendees: Avery, Kim, Al` left `Kim` and `Al` raw in both modes,
  because the identity-line pass only matched capitalized words of four or more
  letters.
- Fixes a leak of domains at the end of a sentence. A domain directly followed
  by a period, as in `connect to db01.internal.example.`, was not redacted at
  all in either mode, because the domain pattern refused any following `.`. It
  now matches unless another label follows the period.
- Fixes a leak of bare domains with a country-code ending. Only `com`, `dev`,
  `io`, `net`, `org`, `app`, `cloud`, `local`, `internal`, `invalid`, and
  `example` were recognized, so `ugyfel.hu`, `client.co.uk`, `db.acme.de`, or
  `a.example.com.au` reached the agent unchanged unless they were part of an
  email address or URL. Every two-letter country code and `eu` is now
  recognized, written in lower case. Country codes that are far more often a
  file extension or a code attribute (`md`, `rs`, `py`, `sh`, `id`, `so`,
  `tf`, `cc`, `mk`, `pm`, `ps`) are left out, so `README.md`, `main.rs`, and
  `user.id` stay as they are, and a country code right before `(` or `[`
  (`model.to(device)`, `df.at[0]`) is not taken for a domain.
- The README's first example now shows the output of the default `strict`
  mode, and says what `--mode balanced` changes. It used to show balanced
  output without naming the mode.

## 0.10.0 — 2026-10-15

- Adds alias groups. `[redaction.aliases]` maps a canonical value (a
  configured client, organization, person, or term) to other forms of the same
  entity, for example `"Avery Example" = ["Avery", "avery@example.com"]`.
  Each alias is redacted in its own right with configured-term boundaries and
  gets a linked placeholder that shares the canonical placeholder's entity hex
  and adds a keyed form suffix, `[PERSON_<entity>.<form>]`, so an agent can
  tell that the forms belong to one entity. The canonical placeholder is
  unchanged, and every other placeholder is byte-identical without groups.
- A linked form keeps the category of whichever built-in stage or plugged
  detector redacts it (an email alias stays `EMAIL_`), and longest-match
  ordering still applies. The form suffix is the first 32 bits of an HMAC
  keyed by the vault salt; two aliases of one group never share one.
- `redctx rehydrate` and `redctx_submit_doc` restore each form to its own
  spelling, still from a rescan of the private root, and controlled writes
  re-redact restored alias forms before publishing. An alias's previous
  placeholder in the same category still restores it, so documents redacted
  before the group was declared keep rehydrating. Unresolvable linked
  placeholders are refused like any other.
- Invalid groups fail closed with messages that name groups by position and
  never echo values: unconfigured canonical values or ones a built-in stage
  redacts before configured terms, aliases that repeat their own or another
  group's canonical value or another group's alias, allow-listed or reserved
  aliases, values over 256 characters or 16 words, empty groups, more than 64
  aliases, and form-suffix clashes. Live policy reload applies group changes.
- `redctx doctor` reports `alias_groups` and `aliases` counts, and `redctx
  audit` adds an `alias groups` check that counts forms which do not redact as
  one linked placeholder on their own. The `redctx_search` description
  explains how to find every form by the shared hex; the tool output schema
  and `redctx_doctor` description mention linked forms.
- Path redaction now leaves whole placeholders untouched before redacting
  path tokens, and the raw-search prefilter is skipped for queries that could
  be a fragment of a linked placeholder.
- `redctx discover` proposes alias groups for review in its draft, with
  deterministic rules that need no model: a person's first name when it is
  used on its own, is unambiguous among known names, and is not a common
  word; and email addresses whose local part spells exactly one known
  person's name. The model may suggest groups under an `aliases` key; its
  suggestions must occur as whole words in their file. All proposals pass the
  alias-group checks against the draft, and dropped ones are only counted.
  `--raw-discovery` skips the deterministic rules.
- `discover-update` merges alias groups monotonically: it always carries a
  `--seed-config`'s `[redaction.aliases]` table, adds groups proposed from the
  documents only with the new `--include-discovered-aliases` flag, never
  removes or rewrites existing groups, skips conflicting or invalid
  additions, and prints `alias_counts`. It also keeps other `[redaction.*]`
  sub-tables unchanged, recognizes table headers followed by comments, adds
  an explicit `[redaction]` table when a config has only sub-tables, and adds
  missing keys before a section's trailing blank lines.
- `redctx discover` and `discover-update` no longer reclassify organization,
  client, or term values that look like full names (for example
  `Example Lantern Labs`) as people. They keep the detector's or model's
  category and placeholder, and no longer count as known people when alias
  groups are proposed. Post-processing still drops generic, public, and role
  values.
- `redctx discover --detector` and `discover-update --detector` no longer move
  lowercase detector-tagged values (for example a codename matched by a
  `patterns` rule) to `allow`, where they disabled redaction of that value,
  including the detector's own redaction at serving time. They now stay in
  `terms`. Ollama discovery still moves likely tool and package names to
  `allow`.
- Directory traversal (tree, list, search, bundle, retrieve, resources, the
  path index, rehydration and the audit link scan) now charges each directory
  once against the traversal entry limit instead of twice, so trees with many
  directories no longer hit `Traversal entry limit exceeded.` early.
- The MCP tree, list, read, search, bundle, stat, and audit tools and opaque
  `@p_` reference resolution now honour `--max-traversal-entries`,
  `--max-raw-bytes-per-file`, and `--max-total-raw-bytes` instead of the
  built-in defaults, so a raised limit serves larger trees and a lowered one
  bounds every tool. The CLI's `--max-entries` now also bounds `@p_`
  resolution.
- The MCP read, search, and bundle tool descriptions now name the server's
  per-file byte limit (and, for search and bundle, its total byte limit) with
  their defaults instead of stating a fixed 5 MB, so agents are not misled when
  `--max-raw-bytes-per-file` or `--max-total-raw-bytes` is changed.
- The package is now classified as `Development Status :: 4 - Beta` instead
  of `3 - Alpha`. The configuration format, CLI, and MCP tools are stable
  enough for everyday use, though they may still change before 1.0.

## 0.9.0 — 2026-10-10

- Introduces an internal source adapter interface so private data sources
  plug into one redaction boundary. Sources own opaque references (path ids,
  issue references, author aliases); the CLI and MCP layer redacts all content
  before it leaves the process.
- Ports the filesystem root and GitHub issues onto that interface. GitHub
  issues are now fetched as structured records and redacted by a shared
  renderer, and the MCP GitHub tools call the GitHub source directly instead
  of routing through CLI command plumbing. Tool names, schemas, output text,
  error messages, placeholders, path ids, and author aliases are unchanged.
- GitHub issue numbers and comment counts are printed only when upstream sends
  non-negative integers (otherwise `?` and `0`), so crafted upstream values
  cannot bypass redaction. GitHub responses larger than 8 MiB now fail with
  `GitHub response too large.`, and GitHub limit arguments are validated
  before any upstream request.
- Ranked retrieval now ranks documents yielded by a source rather than walking
  the filesystem itself, with identical ranking, citations, and limits.
- Live policy reload rebuilds the whole source registry (filesystem and
  GitHub) together with the redaction rules from the same validated policy. A
  failed rebuild blocks context access and keeps the previous sources, like any
  other invalid policy.
- Adds source conformance tests and pins the advertised MCP tool surface.
- Adds pluggable detectors. The built-in detectors remain the always-on,
  dependency-free baseline; additional local detectors enabled with the
  repeatable `--detector NAME[=ARGUMENT]` option on `redctx` and `redctx-mcp`
  can only add redaction. Detectors nominate spans with canonical placeholder
  categories, and the engine redacts every occurrence through the existing
  deterministic placeholder, collision, and rehydration machinery. The allow
  list wins over plugged detectors, detectors never run on paths, and detector
  failures fail closed with `Detector failed.`. Output without detectors is
  byte-identical, and the MCP tool surface is unchanged.
- Adds the built-in `patterns` detector (`--detector patterns=rules.toml`) for
  operator regex rules. Rules are screened for catastrophic backtracking and
  stress-tested once at startup in a killable process over inputs built from
  each rule's own character classes and literal prefix (including inputs that
  alternate word and non-word characters, which reject `\b`-anchored rules
  such as the common unbounded email regex), at 10,000 and 40,000
  characters (about 2.5 s for 256 simple rules); a rule is rejected by number
  as too slow (over 2 s on one input) or superlinear (more than 8x the CPU
  time on the larger input). Its rules file is never served or overwritten
  when it lies under the root.
- Detector nominations are applied after every built-in stage, so detectors
  never weaken the baseline. Every nominated span is redacted at its own
  position, except characters of allow-listed phrases and existing
  placeholder tokens, even when nominations overlap each other or an allowed
  word, when the baseline already redacted part of it, or when it sits inside
  a longer word; remnants keep only ASCII whitespace and ASCII punctuation at
  their edges. Other occurrences of each value are redacted too, with
  strictly ASCII word boundaries; overlapping occurrences of one value merge
  into one range, so output stays proportional to the text. Nominated case
  variants that `casefold()` and the regex engine treat differently are all
  matched, and the longest value wins across categories.
- Nominations are bounded per text (20,000 spans per detector, 2,000 distinct
  values) and fail closed with `Detector nomination limit exceeded.`. Spans
  over 256 characters or 16 words, and the longest values once a text's values
  exceed 32,768 characters, are redacted only where they were nominated and
  counted as `positional`.
- A directory declared in a detector's `protected_paths` protects everything
  below it.
- `redctx_submit_doc` refuses any `target_path` containing `:`, so an NTFS
  alternate data stream such as `terms.txt:notes` can no longer slip past the
  protected-path checks, and a failed publication removes its temporary file
  and reports `Could not publish output atomically.`.
- `resources/read` errors go through the same safe-message filter as tool
  errors.
- `redctx_submit_doc` refuses to write the config file, term files, detector
  protected paths, and never-serve names (`.env*`, `*.key`, `*.pem`, `*.crt`)
  with `Write target is protected.`, even with `overwrite`.
- Ships `redacted_context_mcp.testing.DetectorConformance` so third-party
  detectors can run the engine's contract tests.
- Third-party detector factories can register under the
  `redacted_context_mcp.detectors` entry-point group.
- Controlled-write rehydration and round-trip verification use the active
  detectors, and live policy reload keeps the same detector instances.
- Receipts gain a `detectors` list (name, version, nominated values,
  positional-only spans) when detectors are active, and the tool output schema
  declares this optional `receipt.detectors` property; `redctx doctor` and
  `redctx audit` report active detectors without their arguments.
- `redctx discover` and `discover-update` accept their own `--detector` to
  draft terms with a local detector instead of an Ollama model. The global
  `--detector` does not switch discovery away from Ollama, and `--model` or
  `--endpoint` together with the subcommand `--detector` is an error.
- Adds the optional `presidio` detector (`pip install
  "redacted-context-mcp[presidio]"`, `--detector presidio[=OPTIONS]`), a
  Microsoft Presidio adapter with options `model`, `language`, `threshold`,
  `entities`, `include_dates`, and `map`. Presidio entity types map to
  canonical categories; unmapped types and dates are skipped by default.
  Missing spaCy models are reported at startup and never downloaded
  implicitly. The adapter makes no network calls and writes nothing at request
  time (its email recognizer uses the Public Suffix List bundled with
  `tldextract` instead of downloading and caching one), keeps spaCy on the CPU
  (`PRESIDIO_DEVICE=cpu` unless set), rejects `map` entity types Presidio does
  not report, and records its version as
  `<presidio-analyzer version>/<spaCy model package>-<model version>`.
- Adds the optional `gliner` detector (`pip install
  "redacted-context-mcp[gliner]"`, `--detector gliner[=OPTIONS]`), a GLiNER
  zero-shot NER adapter with options `model`, `revision`, `threshold`,
  `labels`, `offline`, `window`, `overlap`, and `max_tokens`. Long text is
  analyzed in overlapping windows of at most 300 words and 512 subword tokens
  (label prompt included, counted with the model's tokenizer), so token-heavy
  text cannot hide a later name; runs longer than 64 characters without a
  break are split for windowing, and windows made only of them are skipped.
  `model` must be a Hub id or an absolute path to an existing directory, so a
  relative or mistyped path is never sent to the Hub. Without `offline=true`
  the Hub is contacted at every startup; pin `revision` for reproducible
  detections. Models with a non-whitespace word splitter are rejected.
  Receipts record `<gliner version>/urchade/gliner_small-v2.1` for the default
  model and `<gliner version>/custom` for any other model id or local
  directory.
- Adapter spans of one category nested inside another span of the same
  category collapse into it; nested spans of a different category are kept so
  their other occurrences are redacted. Span ends are extended over trailing
  combining marks, so decomposed accents are never cut off.
- Both adapters are lazy built-ins; importing the package never imports the
  optional libraries, and `dependencies` stays empty. Built-in detectors are
  no longer also registered as entry points, which they could never be
  resolved through. A CI job runs the Presidio adapter against the real
  library.
- Moves the regex backtracking screen into `regex_safety.py`; `core` keeps
  re-exporting it.
- The `patterns` stress test no longer sporadically rejects linear rules
  (such as the bounded email rule) on busy machines. Growth is measured in
  process CPU time instead of wall time, the limit is 8x (midway between
  linear 4x and quadratic 16x) instead of 6x, and a suspicious rule is
  re-timed with interleaved runs up to five times instead of three. The
  2-second wall-time limit per input is unchanged.
- Rewrites the MCP tool descriptions so each one states what the tool returns
  and the shape of its output, when to use it instead of a sibling
  (`redctx_search` versus `redctx_retrieve`, `redctx_tree` versus
  `redctx_list`, `redctx_read` versus `redctx_bundle`, the GitHub list and
  search tools, `redctx_doctor` versus `redctx_audit`), and the limits,
  truncation markers, untrusted-content labels, and network use an agent
  needs to know. Every tool parameter now has a description with its format,
  default, and bounds, and the shared output schema documents `text` and the
  redaction receipt fields. Tool names, parameter names, types, constraints,
  annotations, and behaviour are unchanged. The MCP server instructions now
  name `redctx_search` for exact or regex line matches, and the README lists
  every MCP tool, including the GitHub tools and `redctx_submit_doc`.
- Marks `redctx_github_repos` as closed-world (`openWorldHint: false`): it
  only reads the local repo aliases and never contacts GitHub.
- GitHub issue and comment bodies truncated by `max_body_chars` no longer
  split a redaction placeholder; the cut moves back to the start of the
  placeholder, as file reads already do. The `[TRUNCATED]` marker is
  unchanged.
- Reading a file with a start line past its end and no end line now fails
  with `--start-line is beyond the end of the file.` instead of the misleading
  `--end-line must be greater than or equal to --start-line.`, on both the CLI
  and the MCP `redctx_read` tool.
- Failed GitHub requests no longer name the configured `token_env` variable.
  The error, which reaches MCP clients verbatim, now says "its token
  environment variable (token_env)" instead, so an operator-chosen name such
  as one carrying a client name stays in the local config. The repo alias and
  HTTP status code are still reported.
- The README now explains the redaction layer with Mermaid diagrams: a new How
  It Works section (architecture and the placeholder round trip), setup, the
  trust boundary, one tool call end to end, the tool map, controlled writes,
  live policy reload, detectors, `patterns` rule admission, GitHub issues, and
  discovery. The MCP tools are grouped in a table by purpose, and prose that
  disagreed with the code is corrected: only comment authors get opaque ids,
  a slow `patterns` rule is timed at most five times, and discovery keeps
  values through a case-insensitive substring match.
- The PyPI project description now renders cleanly. A build-time
  `hatch-fancy-pypi-readme` hook replaces each Mermaid diagram, which PyPI
  shows as raw code, with a link to the README on GitHub and turns relative
  file links into absolute GitHub links. `README.md` itself is unchanged, and
  the package still has no runtime dependencies.

## 0.8.0 — 2026-09-12

- Adds dependency-free `redctx retrieve` / `redctx_retrieve` for ranked,
  redacted passages with opaque references, line citations, and output budgets.
- Adds the optional `documents` extra and explicit `--documents` flag for local
  MarkItDown extraction of DOCX, PPTX, PDF, XLSX, and XLS across context tools.
- Redacts whole files before applying read/head/tail line ranges so multiline
  secrets cannot escape when a range excludes their delimiters.
- Automatically reloads local MCP redaction rules and referenced term files
  before context requests, including updates made by `discover-update`.
- Invalidates cached resources, path indexes, and old rehydration mappings when
  the policy changes. Invalid or removed previously loaded inputs block access
  until repaired, with non-sensitive errors and recovery on a later request.
- Refuses live salt rotation to preserve reference consistency; salt changes
  require restarting the server and obtaining new opaque references.

## 0.7.1

Public-launch polish release.

- Refreshes the README and setup guide around the published PyPI package,
  including a shorter introduction, working quick start, and clearer security
  boundary.
- Adds a self-contained fictional-data demo for auditing, redacted output, and
  MCP server startup without private data or third-party credentials.
- Adds a valid Documentation project link and strengthens CI checks for built
  distributions and installed console commands.
- Separates non-privileged package building from PyPI Trusted Publishing and
  publishes the exact distributions produced by the build job.
- Adds official MCP Inspector smoke validation for the supported legacy and
  modern stdio protocol modes. This is protocol integration coverage, not a
  claim of full MCP conformance.

## 0.7.0

Security hardening release.

- Never serves the redaction config, configured term files, `.env*`, `*.key`,
  `*.pem`, or `*.crt` through redacted tools, even with `--include-private`.
- Redacts bare long hex strings (the persisted vault-salt shape) and
  `salt`-keyed assignments as secrets in the default detector profile, closing
  a vault-salt disclosure path.
- Adds Google API key (`AIza...`) detection to the default secret patterns.
- Screens user-supplied search regexes for catastrophic-backtracking shapes
  and rejects them; MCP searches now enforce a server-side operation deadline
  checked per file and per matching line.
- Caps MCP stdio request line size so clients cannot exhaust server memory.
- Controlled-write rehydration maps no longer scan the write subdirectory,
  preventing agent-written content from poisoning later rehydration.
- Verifies `redctx_submit_doc` output re-redacts consistently on read-back and
  rejects writes that would leak restored values past redaction boundaries.
- Refuses non-loopback plain-http Ollama discovery endpoints unless
  `--allow-remote-endpoint` is passed.
- Truncation no longer splits redaction placeholders mid-token.
- Matches user-supplied search regexes in an isolated, killable child process
  so catastrophic patterns can never hang the single-threaded server; the
  static backtracking screen now also rejects ambiguous dots, negated
  classes, nested-group hazards, and high-repetition bounded quantifiers.
- Case-folds never-serve matching so `.ENV`, `server.PEM`, and similar
  case-mangled variants are refused on case-insensitive filesystems, and
  protects an explicit `--config` file like the default config.
- Redacts salt assignments with short, spaced, or triple-quoted values,
  256-bit-plus hex runs of any length, and underscore-qualified secret
  assignments such as `DB_PASSWORD=...`; treats configured GitHub
  owner/repo identifiers as redaction terms.
- Verifies `redctx_submit_doc` output against both strict and balanced
  redaction modes and builds rehydration maps solely from the scanned
  corpus, closing adjacent-placeholder and interactive-read aliasing gaps.
- Reports an error for oversized unterminated stdio request lines and accepts
  `localhost.` (trailing-dot) Ollama endpoints.

## 0.6.0

- Adds dual-era MCP support for stateless protocol version `2026-07-28` while
  preserving the legacy initialization flow through `2025-11-25`.
- Adds `server/discover`, per-request modern metadata validation, structured
  unsupported-version errors, modern result metadata, and cache hints.
- Keeps opaque path ids, the redacted content cache, and the persistent vault
  salt independent of MCP protocol sessions.

## 0.5.0

- Adds a reusable document-discovery and monotonic TOML-update API plus the
  `redctx discover-update` JSONL CLI for local Git-hook integrations.
- Rejects discovery values absent from their source document and supports
  fail-closed document-size limits and seed-only config merges.
- Adds extended-profile detection for common `sp-`, `svc-`, and `sa-` service
  account identifiers.

## 0.4.0

- Revalidates stale opaque ids, rejects detected symlink/reparse substitutions,
  and verifies file metadata around content reads where the standard library
  allows.
- Changes default vault-salt handling so missing state creates and persists a
  new random salt, while malformed or unsafe existing state fails closed instead
  of silently rotating aliases.
- Adds per-call redaction receipts, bounded operation budgets, and a bounded
  redacted-only MCP resource cache.
- Preserves line counts when multi-line secrets are redacted before search
  output is split into lines.
- Speeds ordinary no-match literal searches by using a raw-byte prefilter while
  keeping placeholder-sensitive and regex searches on the full redaction path.
- Adds security regression tests, UTF-8 stdio handling, SHA-pinned CI actions,
  and CI package validation for the 0.4.0 release.

## 0.3.0

- Adds redacted MCP resources with `redctx://p_<id>` URIs alongside the
  existing `redctx_*` tools.
- Updates MCP protocol support to `2025-11-25` and advertises read-only tool
  annotations with stricter input schemas.
- Changes path ids to local-salted HMAC ids to make common filename guesses
  harder.
- Changes placeholders from order-based counters to deterministic HMAC aliases,
  such as `[PERSON_1a2b3c4d]`.
- Expands generic redaction coverage for secrets, tokens, common personal
  identifiers, IP addresses, UUIDs, and domains.
- Adds a CLI-only `redctx rehydrate` command for restoring redacted file or
  folder exports locally from the private source root.
- Adds opt-in MCP `redctx_submit_doc` controlled writes for rehydrating generated
  redacted documents into a configured private-root subdirectory.
- Fixes `redctx discover --format json`.
- Handles UTF-8 BOMs in TOML config and text file reads.
- Adds regression coverage for discovery JSON output, MCP resources, stricter
  tool schemas, salted ids, deterministic placeholders, and redaction leak
  benchmarks.

## 0.1.0

- Initial release candidate.
- Adds `redctx` CLI for redacted local file discovery, read, search, stat, and
  bundle operations.
- Adds `redctx-mcp` stdio MCP server exposing `redctx_*` tools for coding
  agents.
- Supports opaque stable path ids, local TOML redaction configuration, and
  no-dependency runtime operation.
- Adds `redctx discover`, an offline setup command that uses a local Ollama
  model to draft raw redaction terms for human review.
- Discovery output is generically post-processed to reduce noisy `terms`
  entries and move public/default-allowed technical vocabulary to `allow`.
- Adds optional redacted GitHub issue access through configured neutral repo
  aliases and MCP tools.
