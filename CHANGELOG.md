# Changelog

## 1.0.0 (11 December 2026)

- First release, with advisory VTS-SA-2026-1211-GITLABAICONTEXT.
- Local check of a GitLab installation (Omnibus, Docker image, source): version, edition, the wording in `ai_context_helper.rb`, the unpinned glab README link, the group custom instructions feature, and an NGINX `sub_filter` workaround in `gitlab.rb`.
- Optional read-only `SELECT` of group custom AI instructions through `gitlab-psql`, with risky-content heuristics.
- Page check of work item pages (`--url`) or saved page source (`--html`): directive wording, unexpected link domains, AGENTS.md and CLAUDE.md links, inlined custom instructions.
- Log check for requests to the glab README raw URL and AI agent user agents reading work item pages.
- Text and JSON output, exit codes 0 to 3. 40 offline tests; CI on Ubuntu and macOS.
