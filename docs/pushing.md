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

You can create one GitHub App and grant it to selected projects, or create separate GitHub Apps for different projects (each stored under its own numeric App ID). Install each App only on the repositories where yards may push.

1. Open GitHub's App settings:
   - For an organization of your own: open **Organization settings → Developer settings → GitHub Apps → New GitHub App**.
   - For a personal account: open **Settings → Developer settings → GitHub Apps → New GitHub App**.
2. Set **GitHub App name** to a unique name (for example `<your-organization>-sandyard-test` or `<your-handle>-sandyard-test`).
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
4. Click **Install** next to your account or your organization.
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

   When Sandyard asks for the App ID or the key file path in your terminal, give the path of the `.pem` file, not the key itself. After each answer, Sandyard waits one second for quiet and discards any extra lines so a pasted key does not reach your shell, and refuses without repeating your answer in error messages. Ctrl-C, Ctrl-D, or closing the terminal cancels without storing anything; pressing Enter alone still reuses a stored App ID and key. Ctrl-Z does not pause at these two prompts. If you pasted a private key, it is on your screen now: clear the screen, and make a new key at GitHub if the screen is recorded or shared.

   Sandyard checks the repository's default-branch rulesets first (including organization rulesets) with a short-lived `administration: read` token before storing anything on disk: every active ruleset that restricts updates on the default branch must answer `current_user_can_bypass: "never"` for the App, and the App never gets `Administration: Read and write`. Only when that check passes does Sandyard store the private key by its numeric App ID outside every yard in `~/.local/share/sandyard/secrets/` (in an owner-only `0600` file inside a `0700` folder, encrypted with `systemd-creds --user` where that works without `sudo`) and grant this project access to that App. If a different private key is already stored for the same App ID, Sandyard refuses without overwriting either key unless you pass `--replace-key` alongside `--app-id` and `--key-file` (which verifies the new key at GitHub first and replaces the stored key in one atomic rename while keeping existing project grants). If an older unencrypted private-file key is present after `systemd-creds --user` becomes active, passing `--key-file` with the same key, or pressing Enter at the question for the key file, upgrades it to encrypted form; while encryption does not work, Enter leaves it as it is. Once another key is stored encrypted, such a key is given to no yard any more (`app-credentials-missing`), and a start with pushing on, and its preview, refuse (`missing-protection`) with the same step: `sandyard push on` in the project, with Enter at the question for the key file, stores the same key encrypted, so you need neither the file nor a new key. This was tried against the real GitHub with one private test repository; [Limits](limits.md#11-pushing-to-github-and-repository-rules) says what was tried and what was not.
3. Only after `sandyard push on` succeeds without a refusal, and only when no upgrade to a newer systemd is planned (see below), delete the `.pem` file from your downloads folder so only Sandyard's secret store holds it. If `sandyard push on` refuses, keep the `.pem` file until `sandyard push on` succeeds. A disk error can leave the key in the secret store already and can even leave pushing on. When the new settings are visible but the disk did not confirm them, Sandyard names the affected yards and the matching `sandyard push off` command. Check the disk before repeating the original command.
4. To switch pushing off again for the project (or for one yard with `--yard NAME`):

   ```sh
   sandyard push off
   ```

   `sandyard push off` turns pushing off for that project (or yard) while keeping the App's private key in `~/.local/share/sandyard/secrets/` for any other project that has a grant for that App ID. See below for what happens to a running yard and how project grants work.

Before an upgrade to a newer systemd, such as from Ubuntu 24.04 to 26.04, keep the App's `.pem` file. On systemd 255 Sandyard stores the App key in a plain `0600` file. After the upgrade, as soon as one key is stored encrypted, Sandyard gives such a plain file to no yard any more (`app-credentials-missing`), and no command gives the stored key back. Then run `sandyard push on` in a project with a grant for that App and press Enter at the question for the key file: Sandyard stores the key that it has, encrypted, so you need neither the `.pem` file nor a new key. `sandyard push on --app-id 123456 --key-file /path/to/downloaded-key.pem` with the same `.pem` file does the same. Only when the stored key is gone or cannot be used any more, generate a new private key for the App at GitHub and store it with `sandyard push on --app-id 123456 --key-file /path/to/new-key.pem --replace-key`.

`sandyard log` has one line for every branch or tag that the agent pushes. `allowed` means that GitHub reported the update as taken, `allowed, forced` that it was also no fast-forward, or that Sandyard could not tell (`fast-forward-unknown`), and `REFUSED` that the route refused it or cut it off. `NOT TAKEN BY GITHUB` means that GitHub answered and did not take it: its report says so, or it refused the whole request. `NOT KNOWN WHETHER GITHUB TOOK IT` means that the update went out and nothing that GitHub answered says what became of it: the connection broke, the answer could not be read, the answer was that the request timed out or was given up (HTTP 408 or 499), or the push asked for no report. Sandyard then does not guess. The line names the `git ls-remote` command that shows which commit the name has on GitHub now.

When GitHub makes no token for a push, Git in the yard gets `502` with one of these codes, and `sandyard log` has the refused push with the same code and a line with the word `error` that says the same as the yard got. Both are Sandyard's own words with the status number of GitHub's answer, and never a text that GitHub sent:

- `no-token-network`: GitHub gave no answer. There is no network, or GitHub cannot be reached.
- `no-token-clock`: GitHub refused the times in the App's sign-in. The clock of this computer is wrong: set it.
- `no-token-rate-limit`: GitHub's limit of requests is reached. Wait.
- `no-token-app`: the App, its key at GitHub or its installation is gone or suspended, or its rights or repositories were changed. `sandyard push on` outside the yard names what is missing.
- `no-token`: any other answer, such as an error of GitHub's own servers.

A pull request that gets no token has the code `token-mint-failed` and the same sentences.

## 7. Switching pushing off and on again

A yard name containing `..` or ending in `.lock` is valid for a yard, but no Git branch can start with its required `agent/YARD/` prefix. `sandyard push on --yard NAME` refuses for such a yard. With pushing on for the project, the preview and the start warn that the yard cannot push or open pull requests.

When `sandyard push off` has returned, Sandyard sends nothing more of that yard to GitHub. What GitHub has received by then can still take effect there.

Each permission has a number. A running yard keeps the number of its start, and `sandyard push off` and `sandyard push revoke` for that App change it. Both the Git route and the pull-request route compare the project's grant, the yard, the repository, the App, and this number before every request, and again for every piece that they send to GitHub, also when they ask for a token. Sandyard's commands cannot change the setting while such a piece is handed to the kernel, so nothing more is handed over after the command has returned. When the Git route stops a push, it closes the connection in a way that makes the kernel drop what it has not sent yet.

A push on its way stops too, also when the yard sends nothing more or GitHub takes nothing more: several times a second the Git route looks at the setting. It then closes the incomplete connection to GitHub, logs the push as refused, and returns a plain refusal. A fetch in progress breaks off too. Any cached push token is forgotten and revoked then, or at the yard's next Git request (a pull request does not do it, nor does the end of the run), if GitHub answers; otherwise it ends by itself within the hour.

A push token is good for one hour, and the Git route replaces it after 50 minutes, at the yard's next Git request. A token that is replaced, or that GitHub has refused, is revoked after the last request that uses it has ended, or at once when the permission is taken away as above. These tokens are not revoked, and stay good at GitHub until their hour is over:

- every token that Sandyard still has when a run ends, whether by itself, by `sandyard stop` or suddenly: the push token, a replaced one that a request still uses, the token of a pull request that is being opened, and one whose revocation is under way;
- a token that GitHub does not revoke when Sandyard asks for it. `sandyard log` then has a line with the time, the word `error` and the kind of token, without any token: a push token, a pull-request token, or a short-lived token of the rule check of a start, also when that check then refuses the start. `sandyard push on` says the same in the terminal for the tokens of its own check. For push tokens the line says how many there were, and the log has at most one such line a minute. Failures within that minute are counted in one line at the end of that minute; they are missing in the log only when the run ends before;
- a short-lived token of the rule check that Sandyard has when the check is cut off in the middle: `sandyard push on` or a start is stopped or killed, the terminal of the start is closed, or the time for the start or for the check is over. Then nobody asks GitHub to revoke it, and no line in the terminal or in the log says so;
- a token whose answer from GitHub was lost on its way, so that Sandyard never had it.

No such token was ever in the yard: only Sandyard's own programs outside it had it, in their memory: the routes, and for the rule check `sandyard push on` or a helper of the start.

A running yard whose permission was taken away cannot push again until a new start, also after a new `sandyard push grant` and `sandyard push on`. `sandyard push off --yard NAME` does this only to the yard `NAME`: other running yards of the same project keep their number and go on undisturbed, and `NAME` needs a new start after `sandyard push on --yard NAME`. A running yard started without pushing, or for another repository or App, needs a new start too.

What `sandyard push on --yard NAME` gives belongs to that one yard. A project uses one App at a time. Switching to a different App with `--yard NAME` replaces the previous yard selections and leaves pushing off for every other yard of the project. The same happens with `--yard NAME` after the GitHub remote has changed to another repository. `sandyard push on` then says so. `sandyard delete`, `sandyard prune` and the end of `sandyard run --rm` take the name out of the settings before the yard goes, and a start does it once more before it makes a yard with a name that the settings still hold, so a later yard with the same name does not push until you switch pushing on for it. If Sandyard cannot change the settings at that moment, it deletes nothing, or makes no yard, and says so. `sandyard push off --yard NAME` also works for a name that the settings hold and no yard has. A yard that `sandyard push off --yard NAME` closed while pushing was on for the project stays closed under that name, also for a later yard.

When another command of Sandyard is changing the push settings at that moment, the routes wait for it, up to 15 seconds. After that the request ends with `yard-busy`; try it again.

## 8. Project grants

Sandyard stores each GitHub App's private key and project grant list separately by numeric App ID. Pushing and pull-request requests require both an active project grant for that App ID and enabled project (and yard) push permission. Projects are identified by their Git common directory, so linked worktrees share the same grant while a separate clone needs its own grant.

- To let another project on your computer reuse an already-stored GitHub App interactively without passing `--key-file` again, grant that project access outside every yard first:

  ```sh
  sandyard push grant --app-id 123456 --project /path/to/other-project
  ```

  Without a grant for that project, pressing Enter to reuse a stored App key in `sandyard push on` refuses with `grant-required` before touching the stored key.
  If an interrupted revocation left a list of yards with pushing on, `push grant` shows the old list and clears those settings. Its example names the first yard on that list whose name fits a Git branch. If none fits, replace `NAME` with a different yard in the project.
- To take an App away from a project outside every yard:

  ```sh
  sandyard push revoke --app-id 123456 --project /path/to/project
  ```

  Revoking an App grant removes the project's grant and its stored push settings for that App (including its yard list, so a later `sandyard push on --yard NAME` opens only that yard), and stops pushing for running yards of that project using that App. Pushing with a different App is unchanged. `sandyard push revoke --app-id ID --project FOLDER` also works when `FOLDER` has been moved or deleted, also for a linked worktree in which you gave the grant or switched pushing on; if `FOLDER` has no grant on that App, Sandyard lists the folders that do. Every grant of that App whose main folder is or was `FOLDER` ends, and every other grant for which `FOLDER` is or was a worktree is named as still allowed, with the command that ends it by its own main folder, which also works when that folder is gone and says when it would end another grant too; when no grant had `FOLDER` as its main folder, a single grant that had it as a worktree ends, and when more than one had it as a worktree, nothing is revoked and all are named so. `FOLDER` counts as written, also relative to the current folder, with `..` only at the start of a relative path, as in `../b`: after a name `..` could lead through a link to another folder, so with `..` anywhere else, also at the end, the revoke ends nothing and says so. A grant remembers at most 16 worktrees, so one whose list is full is also named, as one that may have been used from `FOLDER`, when `FOLDER` is gone or lies beside its folders. Revoked grants are never recreated when a yard restarts. A start says so when the settings are on for a yard but its grant is missing.
- No command removes a stored App key yet: it stays in `~/.local/share/sandyard/secrets/github-app.app.ID`, also after `sandyard push off` and `sandyard push revoke`. To remove it by hand, first run `sandyard push off` or `sandyard push revoke --app-id ID` in every project that uses the App and stop their yards, then delete that one file. Delete `~/.local/share/sandyard/secrets/.github-app.app.ID.tmp` too, if it is there: a `sandyard push on` that was killed while it stored the key can leave the key, or a part of it, in that file. A project that still has pushing on for the App refuses to start after that, until `sandyard push off` or a new `sandyard push on --app-id ID --key-file FILE`. Delete the key at GitHub too, in the settings of the App: only that makes a copy of it worthless.
- A grant alone leaves pushing off. The `push on` command in the message names the project. To enable only one yard, use `sandyard push on --app-id 123456 --project /path/to/other-project --yard NAME` with your App ID, project folder and yard name.
- The push settings of a project, `~/.local/share/sandyard/push/projects/PROJECT.json`, name their format. If they have a format or a field that this Sandyard does not know, for example because a newer one wrote them, it pushes nothing for that project and the start refuses. Use the newer Sandyard again, or run `sandyard push off` in the project to remove them and `sandyard push on` to set pushing up again.
- If the record of an App cannot be read, it refuses only for the projects of that App; `sandyard push on --app-id ID --key-file FILE` puts it aside and writes a new one for this project, and other projects need `sandyard push grant` again. `sandyard push off` and `sandyard push revoke` also work then.

## 9. Pushing in a project of your own

When the test works, you can switch pushing on for a project of your own, in your personal account or in an organization of your own. Do the same steps for its repository:

1. Give its default branch an active ruleset as in [section 2](#2-protect-the-default-branch-with-an-active-ruleset). Without it, `sandyard push on` refuses.
2. Install the App on this repository too: on the App's page, open **Install App**, choose your account or organization, add the repository under **Only select repositories**, and click **Save**. Or make a new App for it, as in sections 3 and 4.
3. Check its workflows as in [section 5](#5-check-your-workflows-before-enabling-pushing).
4. In your clone of the project, run `sandyard push on --app-id 123456 --key-file /path/to/downloaded-key.pem`. To use the key that Sandyard has stored already, without the `.pem` file, first run `sandyard push grant --app-id 123456 --project .`, as in [section 8](#8-project-grants). Then run `sandyard push on --app-id 123456` in a terminal and press Enter when it asks for the key file.

See [Commands](commands.md#sandyard-push) for the full option list and [When Sandyard refuses](refusals.md) for refusal codes.
