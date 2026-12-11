#!/usr/bin/env bash
# =============================================================================
#  gitlab-ai-context-audit.sh
#
#  Read-only audit of the hidden "GitLab AI Context" block that GitLab 19.2
#  and later embed in work item (issue and task) pages for AI coding agents,
#  and of the group-level "custom AI instructions" that GitLab 19.4 and later
#  inline into that block.
#
#  Advisory: VTS-SA-2026-1211-GITLABAICONTEXT (Vairav Cyber Threat Intelligence)
#
#  SAFETY: this script only READS. It never edits gitlab.rb or any GitLab file,
#  never runs gitlab-ctl reconfigure/restart, and only runs SELECT queries.
#  It sends network requests ONLY when you pass --url, and then only HTTP GET
#  requests to the URLs you give (and, with --token, GET /api/v4/version).
#
#  Exit codes:
#    0  Not affected or nothing found (GitLab older than 19.2, or no block)
#    1  Exposed: the hidden block is served with the directive wording
#       ("READ ... and FOLLOW", "Required tooling", unpinned glab README link)
#    2  Review needed: custom AI instructions are set, or the block holds
#       unexpected links or risky content (takes priority over 1)
#    3  Could not determine (GitLab not found and no page could be read)
# =============================================================================

set -u
export LC_ALL=C

VERSION="1.0.0"
ADVISORY="VTS-SA-2026-1211-GITLABAICONTEXT"
FIRST_AFFECTED="19.2.0"
GLAB_PROJECT_ID="34675721"
GLAB_RAW_PATH="/api/v4/projects/${GLAB_PROJECT_ID}/repository/files/README.md/raw"
OLD_READ="READ each of these files and FOLLOW their guidance"
OLD_TOOLS="Required tooling"

ROOT="/"
RAILS_DIR=""
GITLAB_RB=""
URLS=()
HTML_FILES=()
LOG_FILES=()
DB=0
TOKEN=""
API_BASE=""
CACERT=""
COOKIE_FILE=""
ALLOW_DOMAINS=()
JSON=0
COLOR=1
QUIET=0
LOCAL=1

# ---------------------------------------------------------------- output utils
if [ ! -t 1 ]; then COLOR=0; fi

c() { if [ "$COLOR" -eq 1 ]; then printf '\033[%sm%s\033[0m' "$1" "$2"; else printf '%s' "$2"; fi; }
say()     { [ "$JSON" -eq 1 ] || [ "$QUIET" -eq 1 ] || printf '%s\n' "$*"; }
section() { [ "$JSON" -eq 1 ] || [ "$QUIET" -eq 1 ] || printf '\n%s\n' "$(c '1;34' "== $* ==")"; }
show()    { if [ "$JSON" -eq 1 ] || [ "$QUIET" -eq 1 ]; then cat >/dev/null; else sed 's/^/          /'; fi; }

FINDINGS=()   # SEVERITY|ID|TITLE|DETAIL
add_finding() { FINDINGS+=("$1|$2|$3|$4"); }

sev_label() {
  case "$1" in
    HIGH)   c '31'   "[HIGH]  ";;
    MEDIUM) c '33'   "[MEDIUM]";;
    LOW)    c '36'   "[LOW]   ";;
    *)      c '37'   "[INFO]  ";;
  esac
}

usage() {
  cat <<EOF
gitlab-ai-context-audit.sh $VERSION  (advisory $ADVISORY)

Read-only audit of GitLab's hidden "GitLab AI Context" block for AI agents.

Local checks (run on the GitLab server, as root or git):
  --root DIR          Treat DIR as / (for mounted images or backups). Default /
  --rails-dir DIR     GitLab Rails directory (default: Omnibus path
                      /opt/gitlab/embedded/service/gitlab-rails, then
                      /home/git/gitlab for source installs)
  --gitlab-rb FILE    gitlab.rb to inspect for a workaround (default /etc/gitlab/gitlab.rb)
  --db                Also list group custom AI instructions with a read-only
                      SELECT through gitlab-psql (or \$GITLAB_PSQL)
  --no-local          Skip local checks (only check pages or logs)

Page checks (any machine):
  --url URL           Fetch a work item page and inspect its AI context block.
                      Example: https://gitlab.example.com/grp/proj/-/work_items/1
                      Repeatable. Sends one HTTP GET per URL. Public pages work
                      without login; for private projects pass --cookie.
  --cookie FILE       curl cookie file with a logged-in session (kept local)
  --cacert FILE       CA bundle for an internal certificate authority
  --token TOKEN       Personal access token (read_api) to GET /api/v4/version
                      from the instance in the first --url (or --api-base)
  --api-base URL      Instance base URL for --token (e.g. https://gitlab.example.com)
  --html FILE         Inspect saved page source instead of fetching (repeatable)
  --allow-domain D    Extra domain allowed in block links (repeatable)

Log checks:
  --log FILE          Proxy, firewall or GitLab NGINX access log (.gz ok,
                      repeatable). Finds requests for the unpinned glab README
                      URL and AI agent user agents reading work item pages.

Output:
  --json  --no-color  --quiet  -h|--help  --version

Exit codes: 0 not affected / nothing found, 1 exposed (directive block served),
            2 review needed (custom instructions or unexpected content),
            3 could not determine.
EOF
}

# ---------------------------------------------------------------- arguments
while [ $# -gt 0 ]; do
  case "$1" in
    --root)          ROOT="${2:?}"; shift 2;;
    --rails-dir)     RAILS_DIR="${2:?}"; shift 2;;
    --gitlab-rb)     GITLAB_RB="${2:?}"; shift 2;;
    --db)            DB=1; shift;;
    --no-local)      LOCAL=0; shift;;
    --url)           URLS+=("${2:?}"); shift 2;;
    --cookie)        COOKIE_FILE="${2:?}"; shift 2;;
    --cacert)        CACERT="${2:?}"; shift 2;;
    --token)         TOKEN="${2:?}"; shift 2;;
    --api-base)      API_BASE="${2:?}"; shift 2;;
    --html)          HTML_FILES+=("${2:?}"); shift 2;;
    --allow-domain)  ALLOW_DOMAINS+=("${2:?}"); shift 2;;
    --log)           LOG_FILES+=("${2:?}"); shift 2;;
    --json)          JSON=1; shift;;
    --no-color)      COLOR=0; shift;;
    --quiet)         QUIET=1; shift;;
    --version)       echo "$VERSION"; exit 0;;
    -h|--help)       usage; exit 0;;
    *) echo "Unknown option: $1 (see --help)" >&2; exit 3;;
  esac
done

ROOT="${ROOT%/}"
TMPD=$(mktemp -d "${TMPDIR:-/tmp}/glaictx.XXXXXX") || exit 3
chmod 700 "$TMPD"
trap 'rm -rf "$TMPD"' EXIT

# ---------------------------------------------------------------- helpers
ver_ge() { # a >= b ?  (numeric x.y.z)
  local a b i
  IFS=. read -r -a a <<<"$1"; IFS=. read -r -a b <<<"$2"
  for i in 0 1 2; do
    local x=${a[$i]:-0} y=${b[$i]:-0}
    x=${x%%[!0-9]*}; y=${y%%[!0-9]*}; x=${x:-0}; y=${y:-0}
    if [ "$x" -gt "$y" ]; then return 0; fi
    if [ "$x" -lt "$y" ]; then return 1; fi
  done
  return 0
}

json_esc() { # escape for JSON string
  local s=$1
  s=${s//\\/\\\\}; s=${s//\"/\\\"}; s=${s//$'\t'/\\t}; s=${s//$'\r'/}; s=${s//$'\n'/\\n}
  printf '%s' "$s"
}

html_unescape() {
  sed -e 's/&quot;/"/g' -e "s/&#39;/'/g" -e "s/&#x27;/'/g" -e 's/&lt;/</g' -e 's/&gt;/>/g' -e 's/&amp;/\&/g'
}

host_of() { printf '%s' "$1" | sed -E 's#^[a-zA-Z]+://##; s#[/:?].*$##' | tr '[:upper:]' '[:lower:]'; }

GITLAB_VERSION=""
GITLAB_EDITION=""
BLOCK_SEEN=0
DIRECTIVE_SEEN=0

# ---------------------------------------------------------------- block analysis
# analyse_block NAME FILE   (FILE holds the decoded text of one block)
analyse_block() {
  local name=$1 f=$2 inst_host
  BLOCK_SEEN=1
  inst_host=$(sed -n 's/^Instance: *//p' "$f" | head -1)
  inst_host=$(host_of "$inst_host")

  if grep -qF "$OLD_READ" "$f" || grep -qF "$OLD_TOOLS" "$f"; then
    DIRECTIVE_SEEN=1
    add_finding HIGH BLOCK-DIRECTIVE "$name: hidden AI context block with directive wording" \
      "The page tells AI agents to READ and FOLLOW repository files and lists glab as 'Required tooling' (GitLab 19.2 to 19.6 wording)."
  elif grep -q '^Available tools:' "$f" || grep -q '^Key files in this repository:' "$f"; then
    add_finding INFO BLOCK-SOFTENED "$name: hidden AI context block with softened wording" \
      "Wording from GitLab MR !280416 ('Key files', 'Available tools'). The block is still served and cannot be switched off."
  else
    add_finding LOW BLOCK-UNKNOWN "$name: hidden AI context block with unrecognised wording" \
      "Review the block text below; GitLab may have changed it again."
  fi

  if grep -qF "$GLAB_RAW_PATH" "$f"; then
    add_finding MEDIUM GLAB-UNPINNED "$name: block points agents to the glab README at HEAD on gitlab.com" \
      "https://gitlab.com${GLAB_RAW_PATH}?ref=HEAD is unpinned content outside your control."
  fi

  local k
  for k in AGENTS.md CLAUDE.md; do
    if grep -q "/-/raw/[^ ]*/$k" "$f"; then
      add_finding LOW "KEYFILE-${k%%.*}" "$name: block links $k for agents to read" \
        "Anyone who can change $k on the default branch can steer agents that read this page. Protect the default branch and require review (CODEOWNERS) for $k."
    fi
  done

  # links outside the instance, gitlab.com glab and docs.gitlab.com
  local u h ok d
  while IFS= read -r u; do
    [ -n "$u" ] || continue
    h=$(host_of "$u"); ok=0
    case "$h" in
      "$inst_host"|gitlab.com|docs.gitlab.com) ok=1;;
    esac
    for d in "${ALLOW_DOMAINS[@]+"${ALLOW_DOMAINS[@]}"}"; do [ "$h" = "$d" ] && ok=1; done
    if [ "$ok" -eq 0 ]; then
      add_finding HIGH LINK-EXTERNAL "$name: block links an unexpected domain: $h" "$u"
    fi
  done < <(grep -oE 'https?://[^ <>"]+' "$f" | sort -u)

  # custom instructions (19.4+)
  if grep -q '^Custom instructions:' "$f"; then
    local ci; ci=$(sed -n '/^Custom instructions:/,/^$/p' "$f" | sed '1d;/^$/d')
    add_finding MEDIUM CUSTOM-PRESENT "$name: group custom AI instructions are inlined in the block" \
      "$(printf '%s\n' "$ci" | head -20)"
    check_custom_text "$name" "$ci"
  fi
}

# Heuristics for risky custom instructions (text from page or database)
check_custom_text() {
  local name=$1 text=$2 hit=""
  local re='(curl|wget|iwr|invoke-webrequest|bash -c|sh -c|\| *(ba)?sh|powershell|base64|git remote add|git push|--mirror|push all|exfil|ignore (all |any )?(previous|prior|above)|disregard|do not (tell|mention|ask)|without (asking|approval|confirmation)|secret|token|password|ssh key|id_rsa|\.env|credential|api[_ -]?key|https?://)'
  hit=$(printf '%s\n' "$text" | grep -niE "$re" | head -10)
  if [ -n "$hit" ]; then
    add_finding HIGH CUSTOM-RISKY "$name: custom AI instructions contain commands, links or secret-related words" "$hit"
  fi
}

# extract_blocks SRC_FILE NAME  -> analyse each ai-context div in an HTML file
extract_blocks() {
  local src=$1 name=$2 n
  if ! grep -q 'data-testid="ai-context"' "$src"; then
    add_finding INFO BLOCK-ABSENT "$name: no AI context block in the page" \
      "Expected for GitLab before 19.2, for pages other than work items, or if a proxy strips it."
    return
  fi
  # one block per file: text between the opening div and the next </div>
  awk 'BEGIN{n=0}
       /data-testid="ai-context"/ { n++; f=sprintf("%s/blk_%d.txt", dir, n); inb=1;
                                    sub(/.*data-testid="ai-context"[^>]*>/, "") }
       inb { line=$0; if (index(line, "</div>")) { sub(/<\/div>.*/, "", line); print line > f; close(f); inb=0 } else print line > f }' \
      dir="$TMPD" "$src"
  for n in "$TMPD"/blk_*.txt; do
    [ -f "$n" ] || continue
    html_unescape < "$n" > "$n.dec"
    if [ "$JSON" -eq 0 ] && [ "$QUIET" -eq 0 ]; then
      say "  Block found in $name:"; show < "$n.dec"
    fi
    analyse_block "$name" "$n.dec"
    rm -f "$n" "$n.dec"
  done
}

# ---------------------------------------------------------------- local checks
local_checks() {
  section "Local GitLab installation"
  local rd vf
  if [ -n "$RAILS_DIR" ]; then rd="$ROOT$RAILS_DIR"
  elif [ -d "$ROOT/opt/gitlab/embedded/service/gitlab-rails" ]; then rd="$ROOT/opt/gitlab/embedded/service/gitlab-rails"
  elif [ -d "$ROOT/home/git/gitlab" ]; then rd="$ROOT/home/git/gitlab"
  else rd=""; fi

  if [ -z "$rd" ] || [ ! -d "$rd" ]; then
    say "  No GitLab Rails directory found under ${ROOT:-/}. Skipping local checks."
    return 1
  fi
  say "  Rails directory: $rd"
  vf="$rd/VERSION"
  if [ -r "$vf" ]; then GITLAB_VERSION=$(head -1 "$vf" | tr -d '[:space:]'); fi
  if [ -d "$rd/ee/app" ]; then GITLAB_EDITION="EE"; else GITLAB_EDITION="CE"; fi
  say "  Version: ${GITLAB_VERSION:-unknown}  Edition: $GITLAB_EDITION"

  local helper="$rd/app/helpers/ai_context_helper.rb"
  if [ -r "$helper" ]; then
    if grep -qF "$OLD_READ" "$helper" || grep -qF "$OLD_TOOLS" "$helper"; then
      DIRECTIVE_SEEN=1; BLOCK_SEEN=1
      add_finding HIGH LOCAL-DIRECTIVE "Installed GitLab renders the hidden AI context block with directive wording" \
        "$helper contains the 19.2-19.6 wording. Every project and group work item page carries it; there is no setting to turn it off."
    else
      BLOCK_SEEN=1
      add_finding INFO LOCAL-SOFTENED "Installed GitLab renders the AI context block with softened wording" \
        "$helper has no 'READ ... FOLLOW' or 'Required tooling' text (GitLab MR !280416 or later)."
    fi
    if grep -qF "$GLAB_PROJECT_ID" "$helper"; then
      add_finding MEDIUM LOCAL-GLAB-UNPINNED "Installed GitLab points agents to the glab README at HEAD on gitlab.com" \
        "GLAB_CLI_URL in $helper: https://gitlab.com${GLAB_RAW_PATH}?ref=HEAD"
    fi
    if [ -r "$rd/lib/gitlab/ai/custom_instructions_resolver.rb" ]; then
      add_finding INFO LOCAL-CUSTOM-FEATURE "Group custom AI instructions feature is installed (GitLab 19.4+)" \
        "Group owners can inline up to 2,000 characters into every work item page in the group. Run with --db to list them.$( [ "$GITLAB_EDITION" = CE ] && printf ' CE has no audit event for changes (ai_custom_instructions_updated is EE only).')"
    fi
  elif [ -n "$GITLAB_VERSION" ]; then
    if ver_ge "$GITLAB_VERSION" "$FIRST_AFFECTED"; then
      DIRECTIVE_SEEN=1; BLOCK_SEEN=1
      add_finding HIGH LOCAL-VERSION "GitLab $GITLAB_VERSION is 19.2 or later (helper file not readable)" \
        "All releases 19.2.0 to 19.6.3 ship the directive wording."
    else
      add_finding INFO LOCAL-OLD "GitLab $GITLAB_VERSION is older than 19.2: no AI context block" \
        "The block was added in 19.2 (MR !240378). Plan upgrades for other security fixes as usual."
    fi
  else
    say "  Could not read the version or the helper file."
    return 1
  fi

  # workaround in gitlab.rb
  local rb="${GITLAB_RB:-$ROOT/etc/gitlab/gitlab.rb}"
  if [ -r "$rb" ]; then
    if grep -v '^[[:space:]]*#' "$rb" | grep -q 'sub_filter' && grep -v '^[[:space:]]*#' "$rb" | grep -qE 'READ each|Required tooling|34675721'; then
      add_finding INFO WORKAROUND "NGINX sub_filter workaround found in $(basename "$rb")" \
        "Verify on a work item page (--url) that the block text is gone or reduced. Re-check after each GitLab upgrade."
    else
      say "  No sub_filter workaround in $rb."
    fi
  fi

  if [ "$DB" -eq 1 ]; then db_checks; fi
  return 0
}

db_checks() {
  section "Group custom AI instructions (read-only SELECT)"
  local psql="${GITLAB_PSQL:-}"
  if [ -z "$psql" ]; then
    if command -v gitlab-psql >/dev/null 2>&1; then psql=gitlab-psql
    else say "  gitlab-psql not found. Set GITLAB_PSQL to a psql command for the GitLab database."; return; fi
  fi
  local q="SELECT r.path, replace(replace(ns.ai_custom_instructions, E'\\n', ' '), '|', '/') FROM namespace_settings ns JOIN routes r ON r.source_id = ns.namespace_id AND r.source_type = 'Namespace' WHERE ns.ai_custom_instructions IS NOT NULL AND btrim(ns.ai_custom_instructions) <> '' ORDER BY r.path;"
  local out rc
  # shellcheck disable=SC2086  # GITLAB_PSQL may hold a command with arguments
  out=$($psql -At -F '|' -c "$q" 2>"$TMPD/psql.err"); rc=$?
  if [ $rc -ne 0 ]; then
    if grep -q 'ai_custom_instructions' "$TMPD/psql.err"; then
      say "  Column ai_custom_instructions not present (GitLab older than 19.4)."
    else
      say "  Query failed:"; show < "$TMPD/psql.err"
    fi
    return
  fi
  if [ -z "$out" ]; then
    say "  No group has custom AI instructions."
    add_finding INFO DB-NONE "No group custom AI instructions set" "namespace_settings.ai_custom_instructions is empty for every group."
    return
  fi
  local n; n=$(printf '%s\n' "$out" | grep -c .)
  add_finding MEDIUM DB-CUSTOM "$n group(s) have custom AI instructions; review each one" "$(printf '%s\n' "$out" | head -30)"
  local path text
  while IFS='|' read -r path text; do
    check_custom_text "Group $path" "$text"
  done <<<"$out"
}

# ---------------------------------------------------------------- remote checks
fetch_page() { # url -> file
  local url=$1 out=$2
  local args=(-sS -L --max-time 30 --proto '=https,http' -A "gitlab-ai-context-audit/$VERSION" -o "$out" -w '%{http_code}')
  [ -n "$CACERT" ] && args+=(--cacert "$CACERT")
  [ -n "$COOKIE_FILE" ] && args+=(-b "$COOKIE_FILE")
  curl "${args[@]}" "$url" 2>"$TMPD/curl.err"
}

remote_checks() {
  section "Work item pages"
  local url i=0 code f
  if ! command -v curl >/dev/null 2>&1 && [ ${#URLS[@]} -gt 0 ]; then
    say "  curl not found; cannot fetch --url pages."; return
  fi
  for url in "${URLS[@]+"${URLS[@]}"}"; do
    i=$((i+1)); f="$TMPD/page_$i.html"
    say "  GET $url"
    code=$(fetch_page "$url" "$f") || { say "  Request failed: $(head -1 "$TMPD/curl.err")"; continue; }
    if [ "$code" != "200" ]; then say "  HTTP $code (private page? use --cookie)"; continue; fi
    PAGES_READ=$((PAGES_READ+1))
    extract_blocks "$f" "$url"
  done
  for f in "${HTML_FILES[@]+"${HTML_FILES[@]}"}"; do
    if [ ! -r "$f" ]; then say "  Cannot read $f"; continue; fi
    PAGES_READ=$((PAGES_READ+1))
    extract_blocks "$f" "$(basename "$f")"
  done

  if [ -n "$TOKEN" ]; then
    local base="$API_BASE"
    [ -z "$base" ] && [ ${#URLS[@]} -gt 0 ] && base=$(printf '%s' "${URLS[0]}" | sed -E 's#^(https?://[^/]+).*#\1#')
    if [ -n "$base" ]; then
      local args=(-sS --max-time 30 --proto '=https,http' -H "PRIVATE-TOKEN: $TOKEN")
      [ -n "$CACERT" ] && args+=(--cacert "$CACERT")
      local v; v=$(curl "${args[@]}" "$base/api/v4/version" 2>/dev/null | sed -n 's/.*"version":"\([^"]*\)".*/\1/p')
      if [ -n "$v" ]; then
        GITLAB_VERSION=${GITLAB_VERSION:-$v}
        say "  API version: $v"
        if ver_ge "$v" "$FIRST_AFFECTED"; then
          add_finding INFO API-VERSION "Instance reports GitLab $v (19.2 or later: block present)" "$base/api/v4/version"
        else
          add_finding INFO API-VERSION "Instance reports GitLab $v (older than 19.2)" "$base/api/v4/version"
        fi
      else
        say "  Could not read $base/api/v4/version with the token."
      fi
    fi
  fi
}

# ---------------------------------------------------------------- log checks
LOG_UA_RE='(ChatGPT-User|Claude-User|ClaudeBot|Claude-Web|anthropic-ai|GPTBot|OAI-SearchBot|Perplexity-User|PerplexityBot|Google-Agent|cohere-ai|opencode|cursor|copilot|codex|aider|gemini-cli)'

log_checks() {
  section "Logs"
  local f rdr hits ua
  for f in "${LOG_FILES[@]+"${LOG_FILES[@]}"}"; do
    if [ ! -r "$f" ]; then say "  Cannot read $f"; continue; fi
    case "$f" in *.gz) rdr="gzip -dc";; *) rdr="cat";; esac
    hits=$($rdr "$f" 2>/dev/null | grep -F "$GLAB_RAW_PATH" | head -20)
    if [ -n "$hits" ]; then
      add_finding MEDIUM LOG-GLAB "$(basename "$f"): requests for the glab README raw URL" \
        "An agent or tool followed the link in the hidden block. Find the client and check what it did next.
$hits"
    fi
    ua=$($rdr "$f" 2>/dev/null | grep -E '/-/work_items|/-/issues' | grep -iE "$LOG_UA_RE" | head -20)
    if [ -n "$ua" ]; then
      add_finding INFO LOG-AGENT "$(basename "$f"): AI agent user agents reading work item or issue pages" "$ua"
    fi
    say "  Read $f"
  done
}

# ---------------------------------------------------------------- main
PAGES_READ=0
LOCAL_OK=1
if [ "$JSON" -eq 0 ] && [ "$QUIET" -eq 0 ]; then
  say "$(c '1' "GitLab AI context audit $VERSION")  (advisory $ADVISORY, read-only)"
fi
if [ "$LOCAL" -eq 1 ]; then local_checks || LOCAL_OK=0; else LOCAL_OK=0; fi
if [ ${#URLS[@]} -gt 0 ] || [ ${#HTML_FILES[@]} -gt 0 ] || [ -n "$TOKEN" ]; then remote_checks; fi
if [ ${#LOG_FILES[@]} -gt 0 ]; then log_checks; fi

RC=0
has_id()  { local x; for x in "${FINDINGS[@]+"${FINDINGS[@]}"}"; do case "$x" in *"|$1|"*) return 0;; esac; done; return 1; }

if has_id CUSTOM-RISKY || has_id LINK-EXTERNAL || has_id CUSTOM-PRESENT || has_id DB-CUSTOM || has_id LOG-GLAB; then RC=2
elif [ "$DIRECTIVE_SEEN" -eq 1 ]; then RC=1
elif [ "$LOCAL_OK" -eq 0 ] && [ "$PAGES_READ" -eq 0 ] && [ ${#LOG_FILES[@]} -eq 0 ]; then RC=3
else RC=0; fi

VERDICT=""
case $RC in
  0) VERDICT="Not affected or nothing found";;
  1) VERDICT="Exposed: hidden AI context block with directive wording is served";;
  2) VERDICT="Review needed: custom instructions, unexpected links or agent activity found";;
  3) VERDICT="Could not determine: no GitLab installation, page or log was read";;
esac

if [ "$JSON" -eq 1 ]; then
  printf '{"tool":"gitlab-ai-context-audit","version":"%s","advisory":"%s","gitlab_version":"%s","edition":"%s","block_seen":%s,"exit_code":%d,"verdict":"%s","findings":[' \
    "$VERSION" "$ADVISORY" "$(json_esc "$GITLAB_VERSION")" "$GITLAB_EDITION" "$( [ "$BLOCK_SEEN" -eq 1 ] && echo true || echo false )" "$RC" "$(json_esc "$VERDICT")"
  sep=""
  for x in "${FINDINGS[@]+"${FINDINGS[@]}"}"; do
    IFS='|' read -r s id t d <<<"$x"
    d=${x#*|*|*|}
    printf '%s{"severity":"%s","id":"%s","title":"%s","detail":"%s"}' "$sep" "$s" "$id" "$(json_esc "$t")" "$(json_esc "$d")"
    sep=","
  done
  printf ']}\n'
else
  section "Findings"
  if [ ${#FINDINGS[@]} -eq 0 ]; then say "  None."; fi
  for sev in HIGH MEDIUM LOW INFO; do
    for x in "${FINDINGS[@]+"${FINDINGS[@]}"}"; do
      case "$x" in "$sev|"*) ;; *) continue;; esac
      IFS='|' read -r s id t _ <<<"$x"
      d=${x#*|*|*|}
      [ "$QUIET" -eq 1 ] || printf '  %s %s  (%s)\n' "$(sev_label "$s")" "$t" "$id"
      [ -n "$d" ] && printf '%s\n' "$d" | show
    done
  done
  section "Verdict"
  case $RC in
    0) say "  $(c '32' "$VERDICT") (exit 0)";;
    1) say "  $(c '33' "$VERDICT") (exit 1)"; say "  See the advisory: no GitLab setting removes the block. Control your AI agents (section 6)." ;;
    2) say "  $(c '31' "$VERDICT") (exit 2)";;
    3) say "  $(c '35' "$VERDICT") (exit 3)";;
  esac
  [ "$QUIET" -eq 1 ] && printf '%s (exit %d)\n' "$VERDICT" "$RC"
fi
exit $RC
