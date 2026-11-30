---
name: snappwd
description: Securely share secrets and files via CLI (end-to-end encrypted).
homepage: https://snappwd.io
metadata: {"openclaw":{"emoji":"🔐","requires":{"bins":["npm","node"]},"install":[{"id":"npm","kind":"npm","package":"@snappwd/cli","bins":["snappwd"],"label":"Install SnapPwd CLI"}]}}
---

# SnapPwd Skill

Use the `snappwd` CLI to securely share passwords, secrets, and files. All data is encrypted locally before uploading; the server never sees the key.

## Installation

```bash
npm install -g @snappwd/cli
```

## Usage

### Share a Secret (Text)

Encrypts text and returns a one-time shareable URL.

```bash
snappwd put "my super secret password"
# Output: https://snappwd.io/g/uuid#key
```

### Share a File

Encrypts and uploads a file.

```bash
snappwd put-file ./path/to/secret.pdf
# Output: https://snappwd.io/file/uuid#key
```

### Retrieve a Secret

Fetches and decrypts content from a SnapPwd URL.

```bash
snappwd get "https://snappwd.io/g/uuid#key"
```

For files, it will save to the current directory or you can specify output:

```bash
snappwd get "https://snappwd.io/file/uuid#key" -o ./decrypted.pdf
```

### Install a Credential the User Sent You

When the user gives you a SnapPwd link to a credential (API token, password) to put into a config, do NOT run a plain `snappwd get`: it prints the plaintext into your context. Write it straight into the dotenv file instead:

```bash
snappwd get "https://snappwd.io/g/uuid#key" --dotenv /path/to/.env --var API_TOKEN
# Output: Added API_TOKEN in /path/to/.env
```

The value is never printed. An existing `API_TOKEN=` line is replaced; otherwise one is appended. Afterwards, do not `cat` the file or print the variable. If `get` fails with a 404, the link was already opened or has expired: tell the user, and suggest revoking the credential if they did not open it themselves.

Ask the user for a link rather than the credential itself. They can create one at https://snappwd.io or with `snappwd put`.
