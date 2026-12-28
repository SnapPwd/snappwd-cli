---
name: snappwd
description: Share passwords, API keys, tokens, .env values and sensitive files as one-time, expiring SnapPwd links, encrypted locally before upload, and open SnapPwd links (https://snappwd.io/g/...) safely. Use when the user wants to send someone a credential or a secret file, gives you a SnapPwd link, or when a task needs a credential from the user and it should arrive as a link instead of pasted plaintext.
---

# SnapPwd

SnapPwd turns a secret or a file into a link that can be opened once and expires if nobody opens it. The secret text or file contents are encrypted on the user's machine before upload, and the decryption key stays in the link's `#` fragment, which is never sent in an API request. For files, the original filename and content type are uploaded unencrypted.

This extension bundles the `snappwd` MCP server. Use its tools first. Fall back to the `snappwd` CLI only when the MCP tools are unavailable.

## Share a secret

1. Text secret (password, API key, token, `.env` value): call the `snappwd` MCP server's `create_secret` tool with `text`. Text links expire after 1 hour by default; pass `expiration_seconds` (60 to 2592000) if the user asks for a different lifetime.
2. Sensitive file (for example `./database.env`, a private key, a certificate): call `create_file_secret` with the file's absolute `path`. File links expire after 24 hours by default.
3. If the secret is already in a file, share the file rather than reading it into the conversation.
4. Reply with the link and its expiry only. Do not repeat the secret value, and do not open or peek the new link to test it: opening it burns it.

## Open a link the user gives you

- To check whether a link is still valid, call `peek_secret`. It shows the creation time and time left and does not consume the secret.
- To install a received credential (API token, password) into a project, call `get_secret` with `url`, `env_file` and `env_key`. The value is written to that dotenv file as `env_key=value` and only the path comes back, so the plaintext never enters the conversation. Afterwards, do not read the file or print the variable.
- For a file link, call `get_secret` with `url` and optionally `output_path` (which must not exist yet). The file is saved to disk; its contents are not returned.
- Call `get_secret` without `env_file` only when the user wants to see the text itself. The plaintext then enters the conversation.
- Every `get_secret` call burns the link: it cannot be opened again by anyone. If it fails because the secret is not found, the link was already opened or has expired. Tell the user, and suggest revoking the credential if they did not open it themselves.

## Ask for a credential

When a task needs a credential from the user, do not ask them to paste it. Ask for a SnapPwd link instead. They can create one at https://snappwd.io, with `/snappwd:share`, or with `snappwd put` in their own terminal. Then install it with `get_secret` and `env_file` as above.

## Without the MCP server

If the MCP tools are not available, use the CLI (`npx -y @snappwd/cli`, or `snappwd` if it is installed globally):

```bash
snappwd put-file /abs/path/to/secret.env          # share a file
snappwd peek "https://snappwd.io/g/sps-...#..."    # check without opening
snappwd get "https://snappwd.io/g/sps-...#..." --dotenv /abs/path/.env --var API_TOKEN
snappwd get "https://snappwd.io/g/spf-...#..." -o /abs/path/restored.env
```

- Quote links so the shell keeps the `#...` fragment, which carries the key.
- Do not run `snappwd put "<secret>"` yourself: the value would land in shell history and the process list. Ask the user to run it in their own terminal or to use https://snappwd.io. If the value is already in a file, share that file with `put-file`.
- Do not run a plain `snappwd get` on a credential link: it prints the plaintext. Use `--dotenv` and `--var`.

## Rules

- Anyone who has the complete link can open the secret once. Treat the link as sensitive and give it only to the intended recipient.
- Creating a link does not authorize sending it anywhere. Return it to the user unless they named a destination you are allowed to use.
- SnapPwd is for one-time handoffs, not storage. Create a separate link for each recipient.
