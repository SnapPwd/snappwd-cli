# SnapPwd

The `snappwd` MCP server shares secrets and files as one-time, expiring links. Use it instead of pasting a credential into the chat or a file that others can read.

## When to use it

- The user wants to send someone a password, API key, token, `.env` value or other credential: call `create_secret` and give them the link.
- The user wants to send a sensitive file (for example `./database.env`): call `create_file_secret` with its path.
- The user gives you a SnapPwd link (`https://snappwd.io/g/...#...`) and you need the value: call `get_secret`. If they only want to know whether it is still valid, call `peek_secret`, which does not consume it.

## Tools

| Tool | What it does |
|------|--------------|
| `create_secret` | Encrypt `text` and return a one-time link. Optional `expiration_seconds` (default 3600, 60 to 2592000) |
| `create_file_secret` | Encrypt the file at `path` and return a one-time link. Optional `expiration_seconds` (default 86400) |
| `peek_secret` | Show a link's creation time and time left without consuming it |
| `get_secret` | Open a link. This burns it: it cannot be opened again |

## Rules

- Prefer keeping secrets out of the conversation. When the user needs a received credential in a project, call `get_secret` with `env_file` and `env_key`: the value is written to that dotenv file as `env_key=value` and only the path comes back, so the plaintext never enters your context.
- `get_secret` consumes the secret. Do not call it just to check a link; use `peek_secret`.
- Files are saved to disk (`output_path`, or the original filename in the working directory). Their contents are not returned.
- Do not repeat the secret value in your reply after creating a link. Return the link only.

## How it works

Encryption and decryption happen locally in this MCP server process, on the user's machine. The SnapPwd API only receives ciphertext, and the key stays in the link's `#` fragment, which is never sent in an API request. Anyone who has the complete link can open the secret once, so it should go only to the intended recipient. For files, the original filename and content type are uploaded unencrypted.
