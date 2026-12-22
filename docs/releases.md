# Releases and versions

The project uses [semantic versioning](https://semver.org). All releases are built on GitHub for signing by GitHub.

Each commit subject starts with a type. The types of the commits after the last release give the
next version:

| Type | Use it for | Next release |
|---|---|---|
| `bug: ` | A correction | Increments PATCH |
| `feat: ` | A new function or a change in behaviour | Increments MINOR |
| `misc: ` | Tests, CI, documents and formatting | No change |
| `bug!: `, `feat!: ` | A change that is not compatible with the previous release | Increments MAJOR |

CI fails a push or a pull request with a commit (or a pull request title) that has no type. Give
a revert the type of the change that it makes (for example `bug: Revert "..."`). The title check
and the commit check of a pull request use the script and the skip file of the base branch, so a
pull request cannot change them. A pull request that changes the rules (for example adds a type)
is checked with the old rules: merge the new rules first, then use them in a later pull request. In a squash merge, the
merge dialog can still change the commit title after the check passed: keep the type there, because
only the check on main finds that mistake. If a commit with no type gets onto main, add 12 or more
characters of its SHA to `scripts/commit-types-skip.txt`, so that it does not block the next
release.
`scripts/commit-types.sh next` shows the next version.

## How to make a release

1. On main, set the next version in `CMakeLists.txt` and `vcpkg.json`, and add its section to
   `CHANGELOG.md`. Merge this change. A merge into main does not make a release.
2. When CI has passed on that commit, and it is still the tip of main, move the `release` branch
   to it: `git push origin main:release`.
3. The Release workflow checks that the commit is the tip of main and of `release`, that it passed
   CI, and that the commit types give the version in the files. Then it builds, attests, creates
   the tag `vX.Y.Z` and publishes the release. A merge into main before the workflow starts stops
   it: move `release` to the new tip. If the publish job fails after it created the tag or the
   draft release, re-run the failed jobs of that run; it uses the tag that points to the commit and
   the draft. The run keeps the build files for 7 days. After that, re-run all jobs of the run, so
   that it builds them again: the verify job accepts a tag that points to the commit when its
   release is not published, also when main moved after the commit. A release that is published
   already cannot change, and the job stops with an error. GitHub allows a re-run for about 30 days.
   After that, an admin deletes the draft release and the tag, and then moves `release` to the
   tip of main again.

The release steps always come from main: GitHub takes a `workflow_run` workflow from the default
branch. The rulesets in `.github/rulesets` let only an admin move `release` (fast-forward only)
and let only GitHub Actions and admins create `v*` tags. They also refuse a push that changes
`.github/workflows` or `.github/actions`, except by an admin, so the workflows change only on
main. Import them in the repository settings (Rules, Rulesets, Import a ruleset).

The repository settings must also have:

- An environment `release`, with "Deployment branches and tags" set to the branch `main` only
  (a `workflow_run` job runs on the default branch), and a required reviewer if releases need an
  approval. Without the environment, GitHub makes one with no protection.
- Immutable releases turned on (Settings, General, Releases), so that a published release and its
  files cannot change.

`workflows.json` is a push ruleset. GitHub may offer push rulesets only for some repositories (for
example private or internal ones). Without it, a person who can push a branch can run a changed
workflow on that branch, but not the release workflow, which always comes from main.
