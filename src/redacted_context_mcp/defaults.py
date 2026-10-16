"""Default constants and compiled patterns for redacted context access."""

from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path.cwd()
LOCAL_CONFIG = ".agent-context-redactor.toml"
STATE_DIR_ENV = "REDACTED_CONTEXT_STATE_DIR"
SALT_ENV = "REDACTED_CONTEXT_SALT"
TERMS_ENV = "REDACTED_CONTEXT_TERMS"
DETECTOR_PROFILE_ENV = "REDACTED_CONTEXT_DETECTOR_PROFILE"

DEFAULT_MAX_CHARS = 120_000
DEFAULT_MAX_FILES = 80
DEFAULT_MAX_SEARCH_RESULTS = 200
DEFAULT_MAX_RAW_BYTES_PER_FILE = 5_000_000
DEFAULT_MAX_TOTAL_RAW_BYTES = 50_000_000
DEFAULT_MAX_TRAVERSAL_ENTRIES = 10_000
DEFAULT_MAX_RESOURCE_BYTES = 1_000_000
DEFAULT_MCP_SEARCH_SECONDS = 30.0
# Hard wall-clock cap for user-supplied regex matching in one search call,
# enforced by terminating the isolated match worker process.
DEFAULT_REGEX_MATCH_SECONDS = 60.0
DEFAULT_DISCOVERY_MODEL = "gemma4:e4b"
DEFAULT_OLLAMA_ENDPOINT = "http://localhost:11434"
DEFAULT_DISCOVERY_MAX_FILES = 80
# Newest messages read by mail discovery: one model call each.
DEFAULT_DISCOVERY_MAX_MESSAGES = 200
DEFAULT_DISCOVERY_MAX_CHARS = 12_000
DISCOVERY_KEYS = ("clients", "organizations", "people", "terms", "allow")
DISCOVERY_SENSITIVE_KEYS = ("clients", "organizations", "people", "terms")
SYSTEM_CA_CANDIDATES = (
    "/etc/ssl/cert.pem",
    "/opt/homebrew/etc/openssl@3/cert.pem",
    "/usr/local/etc/openssl@3/cert.pem",
)

# Files that are never served through redacted tools, even when the operator
# passes --include-private. The redaction config and term files contain exact
# sensitive terms and the vault salt; env/key/certificate files are secrets.
# Matching is case-folded: on case-insensitive filesystems (macOS APFS,
# Windows) .ENV and server.PEM are the same files as their lowercase forms.
NEVER_SERVE_GLOBS = frozenset(
    {
        LOCAL_CONFIG,
        ".env*",
        "*.crt",
        "*.key",
        "*.pem",
    }
)
NEVER_SERVE_GLOBS_FOLDED = frozenset(pattern.casefold() for pattern in NEVER_SERVE_GLOBS)

DEFAULT_EXCLUDE_DIRS = {
    ".git",
    ".hg",
    ".svn",
    ".claude",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".redacted-context-mcp",
    ".venv",
    "venv",
    "__pycache__",
    "node_modules",
    "personal",
}

DEFAULT_EXCLUDE_GLOBS = {
    LOCAL_CONFIG,
    ".env*",
    "*.crt",
    "*.docx",
    "*.key",
    "*.pem",
    "*.pptx",
    "*.xlsx",
    "*.xls",
    "*.pdf",
    "*.png",
    "*.jpg",
    "*.jpeg",
    "*.gif",
    "*.mp4",
    "*.mov",
    "*.zip",
    "*.tar",
    "*.gz",
}

TEXT_EXTENSIONS = {
    ".cfg",
    ".conf",
    ".csv",
    ".css",
    ".env",
    ".gitignore",
    ".html",
    ".ini",
    ".js",
    ".json",
    ".jsonl",
    ".jsx",
    ".log",
    ".md",
    ".mjs",
    ".py",
    ".rst",
    ".sh",
    ".sql",
    ".toml",
    ".ts",
    ".tsx",
    ".txt",
    ".xml",
    ".yaml",
    ".yml",
}

DEFAULT_ALLOW_TERMS = {
    "ABAC",
    "ACL",
    "AD",
    "ADF",
    "ADLS",
    "AI",
    "API",
    "APIs",
    "ASCII",
    "AWS",
    "Azure",
    "BI",
    "CSV",
    "CI",
    "CD",
    "CI/CD",
    "CLI",
    "CMK",
    "DNS",
    "DOCX",
    "DPIA",
    "DSAR",
    "DevOps",
    "Entra",
    "GDPR",
    "Git",
    "GitHub",
    "HTML",
    "HTTP",
    "HTTPS",
    "JSON",
    "Key Vault",
    "Kubernetes",
    "Markdown",
    "Microsoft",
    "NSG",
    "PDF",
    "PII",
    "PPTX",
    "Power BI",
    "PostgreSQL",
    "Python",
    "RBAC",
    "README",
    "REST",
    "SCIM",
    "SQL",
    "SSL",
    "SSO",
    "TLS",
    "Terraform",
    "UAT",
    "VNet",
    "YAML",
    "XML",
    "Access",
    "Architecture",
    "Assessment",
    "Audit",
    "Classification",
    "Client",
    "Compliance",
    "Confidential",
    "Context",
    "Current",
    "Data",
    "Decision",
    "Decisions",
    "Delivery",
    "Design",
    "Development",
    "Governance",
    "Identity",
    "Internal",
    "Logging",
    "Meeting",
    "Monitoring",
    "Network",
    "Overview",
    "Phase",
    "Platform",
    "Planning",
    "Privacy",
    "Production",
    "Progress",
    "Public",
    "Purpose",
    "Recommendation",
    "Recommendations",
    "Restricted",
    "Risks",
    "Scope",
    "Security",
    "Storage",
    "Summary",
    "Target",
    "Workshop",
}

COMMON_CAPITALIZED_WORDS = {
    "A",
    "An",
    "And",
    "As",
    "At",
    "By",
    "For",
    "From",
    "If",
    "In",
    "Into",
    "It",
    "No",
    "Not",
    "Of",
    "On",
    "Or",
    "The",
    "Then",
    "This",
    "To",
    "With",
    "Without",
}

# Generic words that markdown headings capitalize by convention. On a heading
# line a run of capitalized words keeps these at either end and redacts the
# rest, and strict mode keeps them as single words. Words that are common
# given names or surnames stay out.
HEADING_TERMS = {
    "action",
    "actions",
    "agenda",
    "appendix",
    "approach",
    "assumptions",
    "background",
    "blockers",
    "budget",
    "cases",
    "changed",
    "changelog",
    "changes",
    "checklist",
    "conclusion",
    "conclusions",
    "configuration",
    "constraints",
    "contact",
    "contacts",
    "contents",
    "contributing",
    "costs",
    "criteria",
    "demo",
    "dependencies",
    "deployment",
    "details",
    "discussion",
    "documentation",
    "examples",
    "features",
    "feedback",
    "findings",
    "follow-up",
    "follow-ups",
    "getting",
    "glossary",
    "goals",
    "highlights",
    "history",
    "how",
    "installation",
    "introduction",
    "issues",
    "items",
    "key",
    "known",
    "learned",
    "lessons",
    "license",
    "limitations",
    "links",
    "milestones",
    "minutes",
    "mitigations",
    "next",
    "non-goals",
    "notes",
    "objectives",
    "open",
    "options",
    "outcomes",
    "owner",
    "owners",
    "plan",
    "points",
    "prerequisites",
    "problem",
    "project",
    "questions",
    "quick",
    "reference",
    "references",
    "related",
    "release",
    "requirements",
    "resources",
    "results",
    "retrospective",
    "review",
    "roadmap",
    "roles",
    "rollout",
    "schedule",
    "setup",
    "start",
    "started",
    "status",
    "steps",
    "success",
    "support",
    "table",
    "tasks",
    "testing",
    "timeline",
    "troubleshooting",
    "update",
    "updates",
    "usage",
    "use",
    "what",
    "why",
}

PATH_ALLOW_TERMS = {
    "archive",
    "assessment",
    "audit",
    "body",
    "brainstorm",
    "build",
    "changelog",
    "classification",
    "comms",
    "consolidated",
    "content",
    "context",
    "current",
    "deliverable",
    "deliverables",
    "delivery",
    "design",
    "doc",
    "docs",
    "draft",
    "extracted",
    "federated",
    "generated",
    "governance",
    "handoff",
    "identity",
    "infrastructure",
    "internal",
    "kickoff",
    "knowledge",
    "manual",
    "meeting",
    "meetings",
    "model",
    "network",
    "notes",
    "operating",
    "operational",
    "outputs",
    "phase",
    "planning",
    "platform",
    "policy",
    "presales",
    "progress",
    "proposal",
    "raw",
    "readiness",
    "received",
    "recommendations",
    "recording",
    "reference",
    "repo",
    "research",
    "review",
    "roadmap",
    "security",
    "sections",
    "structure",
    "subscription",
    "support",
    "target",
    "technical",
    "tool",
    "tools",
    "transcript",
    "transcripts",
    "workload",
    "workshop",
    "workshops",
}

MONTHS_AND_DAYS = {
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
    "Sunday",
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
}

URL_RE = re.compile(r"\b(?:https?://|www\.)[^\s<>)\]]+", re.IGNORECASE)
EMAIL_RE = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.IGNORECASE)
GENERIC_SECRET_RE = re.compile(
    r"(?ix)"
    r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|"
    r"\bgithub_pat_[A-Za-z0-9_]{20,}\b|"
    r"\bgh[opsu]_[A-Za-z0-9_]{20,}\b|"
    r"\bsk-[A-Za-z0-9_-]{20,}\b|"
    r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b|"
    r"\bAIza[0-9A-Za-z_-]{35}\b|"
    r"\bBearer\s+[A-Za-z0-9._~+/=-]{12,}\b|"
    r"(?<![A-Za-z])(?:api[_-]?key|secret|token|password|passwd|pwd|private[_-]?key)"
    r"\b\s*[:=]\s*[\"']?[A-Za-z0-9._~+/=@:-]{8,}[\"']?"
)
# Salt-keyed assignments are key material for placeholder HMACs and are
# redacted even for short, spaced, or triple-quoted values.
SALT_ASSIGNMENT_RE = re.compile(
    r"(?ix)(?<![A-Za-z])(?:vault[_-]?salt|redaction[_-]?salt|salt)"
    r"\b\s*[:=]\s*"
    r'(?:"""[^"]{1,512}"""|'
    r"\"[^\"\n]{1,512}\"|'[^'\n]{1,512}'|"
    r"[A-Za-z0-9._~+/=@:-]{1,256})"
)
# Bare 256-bit-or-longer hex strings match the persisted vault-salt format and
# other symmetric key material; redacted even outside the extended profile.
HEX_SECRET_RE = re.compile(r"(?i)(?<![0-9a-f])[0-9a-f]{64,}(?![0-9a-f])")
PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
    re.DOTALL,
)
SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
CREDIT_CARD_RE = re.compile(r"(?<!\d)(?:\d[ -]*?){13,19}(?!\d)")
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
IPV6_RE = re.compile(
    r"(?ix)(?<![0-9A-F:])(?:"
    r"(?:[0-9A-F]{1,4}:){7}[0-9A-F]{1,4}|"
    r"(?:[0-9A-F]{1,4}:){1,7}:|"
    r"(?:[0-9A-F]{1,4}:){1,6}:[0-9A-F]{1,4}|"
    r"(?:[0-9A-F]{1,4}:){1,5}(?::[0-9A-F]{1,4}){1,2}|"
    r"(?:[0-9A-F]{1,4}:){1,4}(?::[0-9A-F]{1,4}){1,3}|"
    r"(?:[0-9A-F]{1,4}:){1,3}(?::[0-9A-F]{1,4}){1,4}|"
    r"(?:[0-9A-F]{1,4}:){1,2}(?::[0-9A-F]{1,4}){1,5}|"
    r"[0-9A-F]{1,4}:(?:(?::[0-9A-F]{1,4}){1,6})|"
    r":(?:(?::[0-9A-F]{1,4}){1,7}|:)"
    r")(?![0-9A-F:])"
)
MAC_RE = re.compile(r"\b[0-9A-F]{2}(?:[:-][0-9A-F]{2}){5}\b", re.IGNORECASE)
IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]){11,30}\b")
DOB_RE = re.compile(
    r"(?ix)\b(?:date\s+of\s+birth|dob|birthdate)\s*[:=]\s*"
    r"(?:\d{4}-\d{2}-\d{2}|\d{1,2}[/-]\d{1,2}[/-]\d{2,4})\b"
)
PASSPORT_RE = re.compile(r"(?ix)\bpassport(?:\s+(?:no|number))?\s*[:=]\s*[A-Z0-9]{6,12}\b")
DRIVER_ID_RE = re.compile(
    r"(?ix)\b(?:driver'?s?\s+licen[cs]e|driving\s+licen[cs]e|driver[_-]?id)"
    r"\s*[:=]\s*[A-Z0-9-]{6,20}\b"
)
SERVICE_ACCOUNT_RE = re.compile(
    r"(?i)\b(?:sp|svc|sa)-[A-Za-z0-9][A-Za-z0-9._-]{2,}\b"
)
CONNECTION_STRING_RE = re.compile(
    r"(?ix)\b(?:"
    r"(?:server|host|data\s+source|uid|user\s+id|password|pwd|accountkey|sharedaccesskey)"
    r"\s*=\s*[^;\s]+;){2,}[^ \n\r]*"
)
UNICODE_CONTROL_RE = re.compile(r"[\u200B-\u200F\u202A-\u202E\u2060-\u206F]")
PROMPT_INJECTION_RE = re.compile(
    r"(?ix)\b(?:ignore\s+(?:all\s+)?previous\s+instructions|"
    r"disregard\s+(?:all\s+)?(?:prior|previous)\s+instructions|"
    r"system\s+prompt|developer\s+message|tool\s+call)\b"
)
UUID_RE = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b",
    re.IGNORECASE,
)
# Mail-only stages (``Redactor.for_mail``). Each one stays linear in practice:
# every quantifier and lookahead is bounded, except a single character-class
# run that ends the pattern or is followed only by a guard on that same class,
# which can neither nest nor backtrack beyond its own run.
#
# A one-time code after a code keyword on the same line. Only the named group
# ``value`` is redacted, so the keyword stays visible. Values are 4-8 digits,
# groups of 3-4 digits (``123-456``, ``123 456``), or 6-10 upper-case letters
# and digits with at least one digit. A value never continues or starts a
# date, time, or version string (``2026-10-15``, ``1.2.3``, ``10:30``).
ONE_TIME_CODE_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9])"
    r"(?:one[ \t-]{0,3}time|pass[ \t]{0,3}code|security[ \t]{1,3}code|login[ \t]{1,3}code|"
    r"sign[ \t-]{0,3}in[ \t]{1,3}code|confirmation[ \t]{1,3}code|verification|code|otp|pin|2fa|mfa)"
    r"(?![A-Za-z0-9])"
    r"[^\r\n]{0,40}?"
    r"(?<![A-Za-z0-9])(?<!\d[-./:])"
    r"(?P<value>\d{3,4}(?:[- ]\d{3,4}){1,2}|(?-i:(?=[A-Z]{0,9}\d)[A-Z0-9]{6,10})|\d{4,8})"
    r"(?![A-Za-z0-9])(?![-./:]\d)"
)
# A link without a scheme that carries a path or query, such as
# ``example.com/reset?token=...``: a host with at least one dot and an
# alphabetic top-level label, an optional port, then ``/`` or ``?`` and the
# rest up to whitespace, a quote, an angle or square bracket, or a closing
# parenthesis. The host may not continue a word, path, address, or URL, so
# full URLs stay with ``URL_RE`` and addresses with the e-mail stages.
SCHEMELESS_LINK_RE = re.compile(
    r"(?<![\w.@/:%+-])"
    r"(?:[A-Za-z0-9][A-Za-z0-9-]{0,62}\.){1,10}[A-Za-z]{2,63}"
    r"(?::\d{1,5})?"
    r"[/?][^\s\"'<>\[\])]+"
)
# An opaque token: a maximal run of 24 or more ``[A-Za-z0-9_-]`` characters
# with a letter and a digit among its first 513, not touching ``@`` (address
# parts are left to the e-mail stages) and not a UUID (left to ``UUID_RE``).
OPAQUE_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_@-])"
    r"(?![0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}(?![A-Za-z0-9_-]))"
    r"(?=[A-Za-z_-]{0,512}[0-9])(?=[0-9_-]{0,512}[A-Za-z])"
    r"[A-Za-z0-9_-]{24,}"
    r"(?![A-Za-z0-9_@-])"
)
# Addresses longer than this (the SMTP path limit) never join the body terms.
MAX_MAIL_ADDRESS_CHARS = 254
# Generic top-level domains a bare domain is recognized by, in any case.
GENERIC_TLDS = ("com", "dev", "io", "net", "org", "app", "cloud", "local", "internal", "invalid", "example")
# Two-letter country-code top-level domains, plus "eu".
COUNTRY_TLDS = frozenset(
    """
    ac ad ae af ag ai al am ao aq ar as at au aw ax az ba bb bd be bf bg bh bi
    bj bm bn bo bq br bs bt bw by bz ca cc cd cf cg ch ci ck cl cm cn co cr cu
    cv cw cx cy cz de dj dk dm do dz ec ee eg er es et eu fi fj fk fm fo fr ga
    gd ge gf gg gh gi gl gm gn gp gq gr gs gt gu gw gy hk hm hn hr ht hu id ie
    il im in io iq ir is it je jm jo jp ke kg kh ki km kn kp kr kw ky kz la lb
    lc li lk lr ls lt lu lv ly ma mc md me mg mh mk ml mm mn mo mp mq mr ms mt
    mu mv mw mx my mz na nc ne nf ng ni nl no np nr nu nz om pa pe pf pg ph pk
    pl pm pn pr ps pt pw py qa re ro rs ru rw sa sb sc sd se sg sh si sk sl sm
    sn so sr ss st sv sx sy sz tc td tf tg th tj tk tl tm tn to tr tt tv tw tz
    ua ug uk us uy uz va vc ve vg vi vn vu wf ws ye yt za zm zw
    """.split()
)
# Country codes that are far more often a file extension or a code attribute
# than a domain ("README.md", "main.rs", "user.id") are not recognized.
FILE_LIKE_TLDS = frozenset({"cc", "id", "md", "mk", "pm", "ps", "py", "rs", "sh", "so", "tf"})
_GENERIC_TLD_PATTERN = "|".join(GENERIC_TLDS)
_COUNTRY_TLD_PATTERN = "|".join(sorted(COUNTRY_TLDS - FILE_LIKE_TLDS))
# A domain may end a sentence: a following "." still matches unless another
# label starts right after it. A country code matches only in lower case and
# never right before "(" or "[", so a typo such as "done.It" or code such as
# "model.to(device)" or "df.at[0]" is left alone.
DOMAIN_RE = re.compile(
    r"(?<![@/\w.-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    rf"(?:(?:{_GENERIC_TLD_PATTERN})|(?-i:{_COUNTRY_TLD_PATTERN})(?![(\[]))"
    r"(?![\w-]|\.[\w-])",
    re.IGNORECASE,
)
PHONE_RE = re.compile(
    r"(?<!\w)(?:\+\d{1,3}[\s.-]?)?(?:\(?\d{2,4}\)?[\s.-]?){2,4}\d{2,4}(?!\w)"
)
HANDLE_RE = re.compile(r"(?<![\w/])@[A-Za-z0-9_][A-Za-z0-9_.-]{1,}")
ORG_SUFFIX_RE = re.compile(
    r"\b(?:[A-Z][A-Za-z0-9&'.-]+(?:\s+|[-_])){0,5}"
    r"[A-Z][A-Za-z0-9&'.-]+\s+"
    r"(?:AG|BV|Corp(?:oration)?|GmbH|Holdings|Inc|Limited|LLC|Ltd|NV|PLC|SA|SAS)\b"
)
# Labels that introduce a list of people, as in "Attendees: Avery, Jordan".
IDENTITY_LABEL = (
    r"(?:attendees?|participants?|stakeholders?|owners?|contacts?|authors?|"
    r"reviewers?|approvers?|speakers?|presenters?)"
)
# Standard email header labels, as in "From: avery@example.com" or "Subject:
# Re: Budget". A hyphenated label counts only as a whole ("Reply-To").
EMAIL_HEADER_LABEL = (
    r"(?:from|to|cc|bcc|subject|date|sent|reply-to|sender|return-path|"
    r"message-id|in-reply-to|references|delivered-to|received|importance)"
)
# Whitespace between the words of a proper name: any amount on one line, or one
# line break so a name wrapped onto the next line still matches. A blank line
# ends the name, and so does an identity label and its colon ("Project Owner:"
# or a label line after a name), which the identity-line pass needs to see. A
# line that starts with an email header label and its colon ends it as well.
NAME_GAP = (
    r"(?:[^\S\r\n]+|[^\S\r\n]*(?:\r\n|\r|\n)[^\S\r\n]*"
    rf"(?!(?i:{EMAIL_HEADER_LABEL})[ \t]*:))"
    rf"(?!(?i:{IDENTITY_LABEL})\b[ \t]*:)"
)
MULTI_PROPER_RE = re.compile(
    r"\b(?:[A-Z][A-Za-z'.-]{2,}|[A-Z]\.)"
    rf"(?:{NAME_GAP}(?:[A-Z][A-Za-z'.-]{{2,}}|[A-Z]\.)){{1,4}}\b"
)
# A markdown ATX heading line: up to three spaces of indent, one to six "#",
# then a space, a tab or the end of the line. Line breaks are the ones line
# counts use: \r\n, \r and \n.
HEADING_LINE_RE = re.compile(r"(?:\A|(?<=[\r\n])) {0,3}#{1,6}(?![^ \t\r\n])[^\r\n]*")
SPEAKER_LABEL_RE = re.compile(r"(?m)^([A-Z][A-Za-z'.-]{2,})(?=[ \t]*:)")
EMAIL_HEADER_LINE_RE = re.compile(rf"(?im)^{EMAIL_HEADER_LABEL}(?=[ \t]*:)")
IDENTITY_LINE_RE = re.compile(rf"(?im)\b({IDENTITY_LABEL})\b([ \t]*):([ \t]*)([^\r\n]*)")
# A name in an identity line's value. It is looser than TITLECASE_TOKEN_RE so
# that two- and three-letter names are caught as well.
IDENTITY_NAME_RE = re.compile(r"\b[A-Z][a-z][A-Za-z'.-]*\b")
TITLECASE_TOKEN_RE = re.compile(r"\b[A-Z][a-z][A-Za-z'.-]{2,}\b")
ACRONYM_RE = re.compile(r"\b[A-Z][A-Z0-9]{2,}\b")
PATH_TOKEN_RE = re.compile(r"(?<!\[)\b[A-Za-z][A-Za-z0-9]{2,}\b(?!_\d{2}\])")
PLACEHOLDER_CATEGORIES = frozenset(
    {
        "CLIENT",
        "ORG",
        "PERSON",
        "SENSITIVE",
        "ENTITY",
        "EMAIL",
        "PHONE",
        "URL",
        "HANDLE",
        "SECRET",
        "SSN",
        "CARD",
        "IP",
        "ID",
        "DOMAIN",
        "IBAN",
        "MAC",
        "DOB",
        "PASSPORT",
        "DRIVER_ID",
        "CONNECTION",
        "SERVICE_ACCOUNT",
        "UNICODE_CONTROL",
        "PROMPT_INJECTION",
    }
)
PLACEHOLDER_CATEGORY_PATTERN = "|".join(sorted(PLACEHOLDER_CATEGORIES, key=len, reverse=True))
# A declared alias form's placeholder is its group's 32-hex entity id, this
# separator, and a keyed form suffix: `[PERSON_<entity>.<form>]`. The
# separator is not a word character, so word boundaries still fall at the
# brackets, and unlike `~` or `*` it is not Markdown emphasis or
# strikethrough syntax when two linked placeholders share a paragraph.
ALIAS_FORM_SEPARATOR = "."
ALIAS_FORM_SUFFIX_HEX = 8
PLACEHOLDER_RE = re.compile(
    rf"\[(?:{PLACEHOLDER_CATEGORY_PATTERN})_"
    rf"(?:\d{{2}}|[0-9a-f]{{8}}|[0-9a-f]{{32}}(?:{re.escape(ALIAS_FORM_SEPARATOR)}[0-9a-f]{{{ALIAS_FORM_SUFFIX_HEX}}})?)\]"
)
# Per-group bound on declared aliases. With 32-bit form suffixes the chance
# that two forms of one group share a suffix stays below one in two million,
# and such a clash is refused when the config loads.
MAX_ALIASES_PER_GROUP = 64
RESERVED_PLACEHOLDER_WORDS = {
    "client",
    "org",
    "organization",
    "person",
    "sensitive",
    "entity",
    "email",
    "phone",
    "url",
    "handle",
}
COUNTRY_OR_REGION_ONLY = {
    "australia",
    "austria",
    "brazil",
    "canada",
    "china",
    "denmark",
    "england",
    "europe",
    "france",
    "germany",
    "hungary",
    "iberia",
    "india",
    "ireland",
    "new zealand",
    "norway",
    "scotland",
    "spain",
    "sweden",
    "switzerland",
    "uk",
    "united kingdom",
    "united states",
    "us",
    "usa"
}
GENERIC_ORG_WORDS = {
    "business",
    "client",
    "company",
    "customer",
    "data platform",
    "department",
    "division",
    "internal",
    "platform",
    "project",
    "team",
    "unit",
}
ROLE_WORDS = {
    "account admin",
    "architect",
    "business partner",
    "clinical director",
    "compliance officer",
    "data engineer",
    "director",
    "head of",
    "lead",
    "manager",
    "owner",
    "practice manager",
    "privacy manager",
    "regional director",
    "role",
    "stakeholder",
    "vp ",
}
NON_PERSON_NAME_WORDS = {
    "account",
    "application",
    "client",
    "company",
    "corp",
    "corporation",
    "customer",
    "data",
    "domain",
    "engineering",
    "finance",
    "infrastructure",
    "lakehouse",
    "master",
    "metadata",
    "migration",
    "operations",
    "partner",
    "partners",
    "platform",
    "policy",
    "program",
    "programme",
    "project",
    "regional",
    "spreadsheet",
    "support",
    "system",
    "team",
    "tenant",
    "vendor",
    "workflow",
}
# Generic vocabulary excluded from round-trip leak probing of restored values.
# Tokens here are common words whose survival in redacted output is expected.
GENERIC_PROBE_STOPWORDS = frozenset(
    term.casefold()
    for term in (
        DEFAULT_ALLOW_TERMS
        | PATH_ALLOW_TERMS
        | COMMON_CAPITALIZED_WORDS
        | HEADING_TERMS
        | MONTHS_AND_DAYS
        | GENERIC_ORG_WORDS
        | NON_PERSON_NAME_WORDS
        | RESERVED_PLACEHOLDER_WORDS
    )
)

GENERIC_TERM_PATTERNS = (
    r"\bfindings?\b",
    r"\bworkflow[s]?\b",
    r"\bdocumentation\b",
    r"\bconfiguration\b",
    r"\bresources?\b",
    r"\bdeployment\b",
    r"\bdesign\b",
    r"\bimplementation\b",
    r"\bassessment\b",
    r"\breview\b",
    r"\btesting\b",
    r"\bvalidation\b",
    r"\breview gates?\b",
    r"\bbranching\b",
    r"\brollback\b",
    r"\bversioning\b",
    r"\bcleanup\b",
    r"\brepo(?:sitory|s)?\b",
    r"\bbundle definition\b",
)
FILENAME_OR_EXTENSION_RE = re.compile(
    r"(?:^|[/\\])[^/\\]+\.(?:md|txt|toml|json|yaml|yml|py|sql|csv|ts|tsx|js|jsx|html|xml)$",
    re.IGNORECASE,
)
REFERENCE_ID_RE = re.compile(
    r"^(?:[MRQD]\d{1,3}(?:\.\d+)?|Q\d{1,3}|BL-D\d+(?:\.\d+|\.x)?|A\.\d+|D\d+(?:\.\d+)?)"
    r"(?:\b|[:\s(])",
    re.IGNORECASE,
)
