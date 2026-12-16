#!/usr/bin/env bash
# Shared patterns for the agent-commit guards (sourced by the hooks).
#
# A commit is an "agent commit" if its message carries AI attribution or its
# author/committer identity is an AI agent or an unconfigured placeholder.

# AI agents / vendors / products whose attribution is not allowed.
AGENT_NAMES='(claude|anthropic|openai|chatgpt|gpt-?[0-9]|copilot|cursor|codex|gemini|devin|aider|codeium|windsurf|tabnine|amazon q|codewhisperer|llm|ai[ -]?(assistant|agent|model))'

# Commit-message lines that mark AI-generated / AI-assisted commits:
#   Co-Authored-By: Claude ...        Powered by Claude
#   Generated with [Claude Code](...) Written with the help of ChatGPT
#   Signed-off-by: Claude ...         the robot emoji footer
AGENT_MSG_RE="((co-authored-by|signed-off-by|assisted-by|generated-by|helped-by):.*${AGENT_NAMES})|((powered|generated|created|written|made|authored|assisted|built|produced|coded|drafted|implemented)( [a-z]+){0,3} (by|with|using|via|from)( [a-z]+){0,3} ${AGENT_NAMES})|(claude\.com/claude-code|claude\.ai/code|\[claude code\]|anthropic\.com)|(🤖)"

# Author/committer identities that must never appear on a commit.
AGENT_IDENT_RE='(noreply@anthropic\.com|@anthropic\.com|claude|copilot|github-actions\[bot\]|cursoragent|devin-ai|aider|openai|chatgpt|you@example\.com|^your name)'

# agent_msg_hit FILE -> prints offending lines, returns 0 if any found.
agent_msg_hit() {
    grep -inE "$AGENT_MSG_RE" "$1"
}

# agent_ident_hit "Name <email>" -> returns 0 if the identity is blocked.
agent_ident_hit() {
    printf '%s\n' "$1" | grep -qiE "$AGENT_IDENT_RE"
}
