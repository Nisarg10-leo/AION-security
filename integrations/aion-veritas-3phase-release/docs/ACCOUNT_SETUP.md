# Local accounts and GitHub connection

## Local AION account

Open AION at `http://127.0.0.1:8765/` and choose **Create account**. Accounts use a local SQLite database at `~/.local/share/aion-veritas/identity.sqlite3` by default. Set `AION_DATABASE_PATH` before starting AION to use a different location. The database directory and file are created with owner-only permissions where the operating system supports them.

AION stores a salted scrypt password hash, account profile, GitHub account identity, the connected account's public-repository snapshot, and up to 50 full repository assessment responses for that account. Passwords and GitHub access tokens are not stored. Sign out removes the current server-side session.

## Optional GitHub account connection

GitHub account linking uses the OAuth web application flow and a random, short-lived state value bound to the current AION session. AION requests no private repository scope. It uses the temporary token to read the signed-in public account and its public, owner repositories, then discards the token. Only the GitHub account identity and the public-repository list are stored locally. Public repository scanning still reads the selected repository through the existing read-only GitHub API adapter.

Create a GitHub OAuth App and configure its callback URL as:

```text
http://127.0.0.1:8765/auth/github/callback
```

Set the OAuth client values in the same terminal used to start AION:

```bash
export AION_GITHUB_CLIENT_ID="your-client-id"
export AION_GITHUB_CLIENT_SECRET="your-client-secret"
export AION_GITHUB_CALLBACK_URL="http://127.0.0.1:8765/auth/github/callback"
./start.sh
```

Keep the client secret on the local server. Never paste it into the browser or commit it to the project. When OAuth is not configured, AION keeps the connection option visible with setup guidance; users can still enter a public GitHub repository URL directly.

The OAuth token has no requested repository scope; GitHub documents that an OAuth App request with no scope is limited to public information. See [GitHub's OAuth web application flow](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/authorizing-oauth-apps) and [OAuth App scopes](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/scopes-for-oauth-apps).

If the connected account has no public repositories, AION says so and explains that the repository owner must change a repository's visibility in GitHub settings before AION can analyze it. AION never changes repository visibility.
