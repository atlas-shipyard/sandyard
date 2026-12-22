# Pushing from a yard: the GitHub App and the throwaway test repository

When pushing is switched on for a project, an agent in a yard can fetch that one GitHub repository, push only its own branches (`agent/YARD/...`), and ask Sandyard to open a pull request from its branch. Your protected branch stays put when GitHub's branch rule is active and the App is not allowed to bypass it.

The App's private key and the short-lived tokens minted from it stay outside every yard.

This page walks through making a throwaway repository with an active branch rule and a GitHub App with the three permissions Sandyard needs. Never test pushing on a real repository or with a personal token.

## 1. Make a throwaway repository

GitHub enforces branch rulesets on private repositories only on paid plans (such as GitHub Pro, GitHub Team, or GitHub Enterprise Cloud). On GitHub Free, branch rulesets work only on public repositories.

1. Open GitHub and click **New repository**.
2. Choose the owner and visibility:
   - Under an organization or personal account on a paid GitHub plan, choose **Private**.
   - On a personal account on GitHub's Free plan, choose **Public**, and keep the repository empty of any private code or notes.
3. Give it a clear throwaway name such as `sandyard-push-test`.
4. Check **Add a README file** so GitHub creates the default branch (`main`) with one initial commit.
5. Click **Create repository**.

## 2. Protect the default branch with an active ruleset

Sandyard refuses to switch pushing on unless the default branch has an active rule that restricts updates.

1. In the throwaway repository, open **Settings → Rules → Rulesets**.
2. Click **New ruleset → New branch ruleset**.
3. Set **Ruleset Name** to `protect-main`.
4. Set **Enforcement status** to **Active** (not **Disabled** and not **Evaluate**).
5. Under **Bypass list**:
   - Add yourself (for example **Repository admin** or **Organization admin**) so you can merge reviewed pull requests yourself.
   - Do **not** add the GitHub App to the bypass list.
6. Under **Target branches**, click **Add target → Include default branch**.
7. Under **Branch rules**, check:
   - **Restrict deletions**
   - **Restrict updates**
   - **Block force pushes**
   - Optionally **Require a pull request before merging** if you want to test review requirements on pull requests.
8. Leave every other box as you need it, and click **Create**.

## 3. Create the GitHub App

You create one GitHub App once and install it only on the repositories where yards may push.

1. Open GitHub's App settings:
   - For the `atlas-shipyard` organization: open **Organization settings → Developer settings → GitHub Apps → New GitHub App**.
   - For a personal account: open **Settings → Developer settings → GitHub Apps → New GitHub App**.
2. Set **GitHub App name** to a unique name (for example `atlas-shipyard-sandyard-test` or `<your-handle>-sandyard-test`).
3. Set **Homepage URL** to `https://github.com/atlas-shipyard/sandyard`.
4. Scroll to **Webhook** and uncheck **Active**. Sandyard never receives webhooks.
5. Open **Permissions → Repository permissions** and set **only** these three permissions:
   1. **Administration**: **Read-only**
   2. **Contents**: **Read and write**
   3. **Pull requests**: **Read and write**

   GitHub turns **Metadata: Read-only** on automatically. Leave every other repository, organization, and account permission — including **Workflows**, **Actions**, **Secrets**, **Environments**, and **Variables** — at **No access**.
6. Under **Where can this GitHub App be installed?**, select **Only on this account**.
7. Click **Create GitHub App**.

## 4. Generate the private key and install the App

1. At the top of your new App's page, note the numeric **App ID**.
2. Scroll down to **Private keys** and click **Generate a private key**. Your browser downloads a `.pem` file to your computer.
3. In the left sidebar of the App's page, click **Install App**.
4. Click **Install** next to your account or `atlas-shipyard`.
5. Choose **Only select repositories**, pick **only** your throwaway repository (`sandyard-push-test`), and click **Install**.

## 5. Check your workflows before enabling pushing

The tokens Sandyard mints never carry the `Workflows` permission, so an agent cannot add or edit files under `.github/workflows/`. However, if a repository already has a workflow triggered on every `push` or `pull_request`, an agent pushing to `agent/YARD/...` can change a build script or test that the existing workflow runs with access to repository secrets.

1. In `.github/workflows/`, restrict `push` workflows so they do not run on `agent/**` branches (for example `branches: [main]` or `branches-ignore: ['agent/**']`).
2. Avoid running untrusted `pull_request` workflows with secrets, or place secrets behind a GitHub Actions environment that requires your manual approval.

When `sandyard push on` sees a workflow in `.github/workflows/` that can run on `agent/*` pushes or pull requests, it prints a warning naming that workflow file.

## 6. Store the App key in Sandyard

1. Clone the throwaway repository onto your computer and move into its folder:

   ```sh
   git clone https://github.com/OWNER/sandyard-push-test.git
   cd sandyard-push-test
   ```

2. Run `sandyard push on` with your App ID and the downloaded `.pem` file (without those flags, Sandyard asks for them in your terminal):

   ```sh
   sandyard push on --app-id 123456 --key-file /path/to/downloaded-key.pem
   ```

   Sandyard checks the repository's default-branch rulesets first (including organization rulesets) with a short-lived `administration: read` token before storing anything on disk: every active ruleset that restricts updates on the default branch must answer `current_user_can_bypass: "never"` for the App, and the App never gets `Administration: Read and write`. Only when that check passes does Sandyard store the private key outside every yard in `~/.local/share/sandyard/secrets/` (in an owner-only `0600` file inside a `0700` folder, encrypted with `systemd-creds --user` where that works without `sudo`). This was tried against the real GitHub with one private test repository; [Limits](limits.md#11-pushing-to-github-and-repository-rules) says what was tried and what was not.
3. Only after `sandyard push on` succeeds without a refusal, delete the `.pem` file from your downloads folder so only Sandyard's secret store holds it. If `sandyard push on` refuses, nothing was stored yet — keep the `.pem` file until `sandyard push on` succeeds.
4. To switch pushing off again for the project (or for one yard with `--yard NAME`):

   ```sh
   sandyard push off
   ```

   `sandyard push off` turns pushing off for that project (or yard) while keeping the shared GitHub App key in `~/.local/share/sandyard/secrets/` for any other project that uses the same App. See below for what happens to a running yard.

## 7. Switching pushing off and on again

When `sandyard push off` has returned, no new branch, commit, or pull request of that yard reaches GitHub, except a request that had been sent completely before.

Both the Git route and the pull-request route check the stored setting (for the same yard, repository, and GitHub App) before connecting or writing a request to GitHub, again after connecting (for the Git route) and after minting a token, and directly before the pull-request `POST`. For a push whose body is still arriving, the Git route holds back the last piece of the body (and the closing chunk, when chunked) and asks again before sending it; if pushing is off, it closes the incomplete connection to GitHub, logs the push as refused, and returns a plain refusal. Any cached push token is forgotten and revoked at the yard's next Git request (a pull request does not do it, nor does the end of the run) if GitHub answers; otherwise it ends by itself within the hour.

A push token is good for one hour, and the Git route replaces it after 50 minutes, at the yard's next Git request. A token that is replaced, or that GitHub has refused, is revoked after the last request that uses it has ended, or at once when the Git route finds pushing switched off. These tokens are not revoked, and stay good at GitHub until their hour is over:

- every token that Sandyard still has when a run ends, whether by itself, by `sandyard stop` or suddenly: the push token, a replaced one that a request still uses, the token of a pull request that is being opened, and one whose revocation is under way;
- a token that GitHub does not revoke when Sandyard asks for it. For push tokens, `sandyard log` then has a line with the time, the word `error` and how many there were, without any token. It has at most one such line a minute. Failures within that minute are counted in the line that the next Git request after it writes; if no such request comes, they are missing in the log, however long the run goes on;
- a token whose answer from GitHub was lost on its way, so that Sandyard never had it.

No such token was ever in the yard: only the route outside it had it, in its memory.

Turning pushing back on with `sandyard push on` for the same repository and App works without a new start. A running yard started without pushing, or for another repository or App, needs a new start.

See [Commands](commands.md#sandyard-push) for the full option list and [When Sandyard refuses](refusals.md) for refusal codes.
