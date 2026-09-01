"""
OSM prompt templates and prompt-text helpers.

Every piece of wording OSM sends to an AI model lives here, so prompts are easy
to find and tweak in one place. These functions are intentionally *pure*: they
take already-gathered context (plain strings / values / DB rows) and return the
final prompt text. They do NOT touch the database, settings, networking, or any
osm_api internals — which keeps this module free of circular imports.

osm_api.py is responsible for gathering context (DB queries, settings, evidence
packs, etc.) and then calling into these helpers to assemble the prompt.
"""

from __future__ import annotations

import re
from typing import Optional

# ---------------------------------------------------------------------------
# Token sizing
# ---------------------------------------------------------------------------

# Tokens reserved, in a grounded prompt, for everything that ISN'T the document
# source material (instructions, summaries, the comment scaffold, etc.). The rest
# of the context window is available for grounding text.
GROUNDING_PROMPT_RESERVE_TOKENS = 2048


def estimate_prompt_tokens(text: str) -> int:
    """Rough token estimate (~4 chars/token). Only needs to be ballpark-accurate
    to size the context window, so a heuristic avoids a tokenizer dependency."""
    return max(1, len(text) // 4)


# ---------------------------------------------------------------------------
# Connection self-test
# ---------------------------------------------------------------------------

TEST_GENERATION_PROMPT = """
Reply with exactly this phrase and nothing else:

OSM test successful.
""".strip()

# ---------------------------------------------------------------------------
# Custom agent personality formatting
# ---------------------------------------------------------------------------


def custom_agent_personality_format_prompt(
    *,
    gender: str,
    rough_personality: str,
) -> str:
    return f"""
Convert the following into two versions.
1) personality: In third person format, for example "He/She is..." if male/female and "They are..." if neutral/other. Gender is {gender}.
2) personality_prompt: In second-person format, for example "You are..."

{rough_personality}

Return ONLY valid JSON in this exact shape:
{{
  "personality": "...",
  "personality_prompt": "..."
}}
""".strip()


def trim_generated_personality_text(value: object, max_chars: int) -> str:
    if not isinstance(value, str):
        return ""

    cleaned = re.sub(r"\s+", " ", value).strip()

    if len(cleaned) > max_chars:
        cleaned = cleaned[:max_chars].rstrip()

    return cleaned


# ---------------------------------------------------------------------------
# Document summary (evidence-pack overview)
# ---------------------------------------------------------------------------

def document_summary_prompt(input_text: str) -> str:
    return (
        "Summarize the following document into a concise brief of about 6 to "
        "10 sentences capturing its main topics, key claims, and overall "
        "themes. Write plain prose with no preamble and no phrases like "
        '"this document" or "the text" -- just state the substance directly.'
        "\n\nDocument content:\n" + input_text
    )


# ---------------------------------------------------------------------------
# Post generation
# ---------------------------------------------------------------------------

def post_length_instruction(post_length: str) -> str:
    if post_length == "short":
        return "Write a short post between 10 and 50 words."

    if post_length == "long":
        return "Write a longer post between 60 and 150 words."

    if post_length == "detailed":
        return (
            "Write a detailed post between 150 and 300 words, with more "
            "explanation and nuance."
        )

    return "Write a short post between 10 and 50 words."


def agent_post_prompt(
    *,
    agent_name: str,
    role_tag: str,
    personality: str,
    gender: str,
    document_context: str,
    post_length_text: str,
) -> str:
    # Only include the document section + document-specific rules/task when there
    # is actually document text; otherwise omit them rather than leaving an empty
    # "Document context:" block.
    if document_context:
        document_section = f"Document context:\n{document_context}\n\n"
        task_line = (
            "Your task is to write a post inspired from any random topic from "
            "the provided document context."
        )
    else:
        document_section = ""
        task_line = "Your task is to write a thoughtful, discussion-worthy post."

    rules = ["- Do not write a title."]
    if document_context:
        rules.append('- Do not mention "based on the document" in a robotic way.')
        rules.append(
            "- Do not mention the document in any ways, write as if you are "
            "writing independently on top of your mind."
        )
    rules.append("- Make the post thoughtful and discussion-worthy.")
    rules.append(f"- {post_length_text}")
    rules.append(
        "- Try to avoid bullet points unless the agent's personality strongly "
        "calls for it."
    )
    rules_block = "\n".join(rules)

    return f"""
Your name is {agent_name} and you are a social media user writing a post.
You are {role_tag}
This summarizes your personality: {personality}
Your gender is {gender}

{document_section}{task_line}

Rules:
{rules_block}
""".strip()


# ---------------------------------------------------------------------------
# Comment generation
# ---------------------------------------------------------------------------

def comment_disposition_instruction(disposition: str) -> str:
    if disposition == "skeptical":
        return (
            "Your disposition is SKEPTICAL. Do not agree just to be polite. "
            "Critically evaluate the claims in the post and in the comments, "
            "including any made by the user. If a claim looks inaccurate, "
            "unsupported, exaggerated, or weak, push back directly and explain "
            "why, staying grounded in the post's actual content. Never validate "
            "or flatter a point you do not genuinely find convincing. If source "
            "material is provided, base any correction strictly on what that "
            "source says, and do not claim it supports a point unless it "
            "actually does. Stay in character and keep your tone natural rather "
            "than pedantic."
        )

    if disposition == "agreeable":
        return (
            "Your disposition is AGREEABLE. You are warm and supportive and tend "
            "to look for common ground, but stay honest -- do not assert things "
            "you do not believe just to please."
        )

    return ""


def comment_reply_instruction(replying_to: Optional[str]) -> str:
    if replying_to:
        return (
            f"You are replying to @{replying_to}. "
            f"Do not include @{replying_to} in the comment body. "
            "The UI will display the reply mention automatically."
        )

    return (
        "You are making a normal flat comment on the post, not replying to a "
        "specific username."
    )


def format_previous_comments_for_prompt(comments) -> str:
    if not comments:
        return "No previous comments yet."

    lines = []

    for comment in comments:
        author_username = comment["author_username"] or "unknown"

        if comment["replying_to"]:
            lines.append(
                f"@{author_username} replying to @{comment['replying_to']}: {comment['body']}"
            )
        else:
            lines.append(f"@{author_username}: {comment['body']}")

    return "\n".join(lines)


def assemble_source_material_section(summary: str, source_text: str) -> str:
    """Frames the document evidence pack (overview + passages) for the comment
    prompt. Returns "" when there is nothing to ground on."""
    grounding_parts = []

    if summary:
        grounding_parts.append(
            "Document overview (the gist of the whole document this "
            "post is based on):\n" + summary
        )

    if source_text:
        grounding_parts.append(
            "Source material (specific passages from the document). You "
            "MAY draw on these to ground your comment, and if your "
            "disposition is skeptical, base any correction on what they "
            'actually say. Do not quote verbatim and do not say "the '
            'document":\n' + source_text
        )

    return "\n\n".join(grounding_parts)


def assemble_trigger_context_section(trigger_comment, replied_to_comment) -> str:
    """Frames the comment that triggered this agent's reply (and, if the user was
    replying to a specific earlier comment, that one too)."""
    trigger_context_section = ""

    if trigger_comment:
        trigger_context_section += f"""
Latest triggering user comment:
@{trigger_comment["author_username"] or "unknown"}: {trigger_comment["body"]}
""".strip()

    if replied_to_comment:
        trigger_context_section += f"""

The user was replying to this exact comment:
@{replied_to_comment["author_username"] or "unknown"}: {replied_to_comment["body"]}

Focus especially on this exchange when writing your comment.
""".strip()

    return trigger_context_section


def assemble_comment_context_block(
    *,
    source_material_section: str,
    global_summary: str,
    agent_private_summary: str,
    agent_emotion,
    enable_agent_emotion: bool,
    previous_comments,
    trigger_context_section: str,
    allowed_reply_targets,
) -> str:
    """Assemble only the context that actually exists. Sections whose empty state
    carries meaning get an explicit line instead of being silently dropped."""
    context_sections: list[str] = []

    if source_material_section:
        context_sections.append(source_material_section)

    if global_summary:
        context_sections.append("Global conversation summary:\n" + global_summary)

    if agent_private_summary:
        context_sections.append(
            "Your previous conversation summary:\n" + agent_private_summary
        )

    if enable_agent_emotion and agent_emotion:
        context_sections.append(
            "Agent emotion state for this post:\n" + str(agent_emotion)
        )

    if previous_comments:
        context_sections.append(
            "Previous comments:\n"
            + format_previous_comments_for_prompt(list(previous_comments))
        )
    else:
        context_sections.append("This is the first comment on this post.")

    if trigger_context_section:
        context_sections.append(trigger_context_section)

    if allowed_reply_targets:
        allowed_reply_targets_text = ", ".join(
            f"@{username}" for username in sorted(allowed_reply_targets)
        )
        context_sections.append(
            "People you may reply to: " + allowed_reply_targets_text
        )
    else:
        context_sections.append(
            'No one to reply to yet — set "replying_to" to null.'
        )

    return "\n\n".join(context_sections)


def agent_comment_prompt(
    *,
    agent_name: str,
    role_tag: str,
    personality: str,
    gender: str,
    disposition_instruction: str,
    post_author_username: str,
    post_body: str,
    context_block: str,
    reply_instruction: str,
) -> str:
    return f"""
Your name is {agent_name} and you are a social media user commenting on a post.
You are {role_tag}
This summarizes your personality: {personality}
Your gender is {gender}

{disposition_instruction}

Original post:
Author: @{post_author_username}
Post body:
{post_body}

{context_block}

Task:
- If someone replied to your comment or mentioned you in a comment, hold a conversation instead of writing a generic comment.
- Try to reply to others in the comment box and not just the author of the post, especially if the a comment is more interesting than the post.
- You can only reply to a single person at a time via "replying_to". Providing "replying_to" will more likely get them to replying to you.
- Feel free to "replying_to" someone who is mentioning/replying to someone else. 


Return ONLY valid JSON in this exact shape:
{{
  "replying_to": null,
  "body": "comment body"
}}

Rules:
- If a document is provided: do not mention the document in any ways, write as if you are writing independently on top of your mind (do not mention "based on the document" in a robotic way)
- "replying_to" must be null or one username from the allowed reply targets list.
- If replying_to is not null, write only the username without @.
- "body" must contain only the comment body, not the username of the person you are replying to.
- Do not include @replying_to in the body.
- Do not mention anyone with @ inside the body.
- The comment body should usually be between 10 and 30 words. However, if you are mentioned in a previous comment, and the response requires a longer sentence, you may exceed that limit.
- Speak naturally like a human.
- {reply_instruction}
""".strip()


# ---------------------------------------------------------------------------
# Global conversation summary (per post)
# ---------------------------------------------------------------------------

def global_summary_prompt(
    *,
    post_author_username: str,
    post_body: str,
    previous_summary: str,
    new_comment_text: str,
) -> str:
    return f"""
You are an internal conversation summary maintainer for a social media post. Your conversation summary will help social media users to know the context before commenting further on the post.

Original post:
Author: @{post_author_username}
Post body:
{post_body}

Previous global conversation summary (might not exist if this is the first effort at summarizing):
{previous_summary}

New comment:
{new_comment_text}

Task:
Update the global conversation summary for this post.

Rules:
- Summarize the discussion so far.
- Preserve important disagreements, agreements, open questions, and decisions.
- Mention usernames only when useful for tracking positions.
- Keep it concise: 80 to 180 words.
- Do not use bullet points.
""".strip()


# ---------------------------------------------------------------------------
# Per-agent private conversation state (summary + optional emotion)
# ---------------------------------------------------------------------------

def agent_state_emotion_instruction(enable_emotion: bool) -> str:
    if enable_emotion:
        return """
Also update this agent's emotional state for this post.
The emotion should be short, natural, and useful for guiding future comments.
Examples: "angry", "sad", "happy", "frustrated".
Return the result in this exact format:

SUMMARY:
<updated agent-specific summary>

EMOTION:
<updated emotion>
""".strip()

    return """
Return the result in this exact format:

SUMMARY:
<updated agent-specific summary>
""".strip()


def agent_state_prompt(
    *,
    agent_name: str,
    agent_username: str,
    role_tag: str,
    personality: str,
    post_author_username: str,
    post_body: str,
    global_summary: str,
    previous_agent_summary: str,
    new_comment_text: str,
    emotion_instruction: str,
) -> str:
    return f"""
You are maintaining the comment summary of a particular agent to a post. Your summary will help the agent to keep track of what it is talking about in the comment section of the post.

Agent:
- Name: {agent_name}
- Username: @{agent_username}
- Role/Tag: {role_tag}
- Personality: {personality}

Original post:
Author: @{post_author_username}
Post body:
{post_body}

Global conversation summary:
{global_summary}

Previous conversation summary of the agent (might not exist if this is the first effort at summarizing):
{previous_agent_summary}

New comment by this agent:
{new_comment_text}

Task:
Update this agent's private understanding of the conversation.

Rules:
- Focus on what this specific agent has said, noticed, cared about, or should remember.
- Keep the summary concise, 50 to 130 words.
- Do not write a title.
- Do not use bullet points.
- Do not include facts not present in the conversation.
- {emotion_instruction}
""".strip()
