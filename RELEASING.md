# Releasing IPS Watch

Releases are built by `.github/workflows/release.yml` on GitHub's Windows runner, never on a
personal computer, so that SignPath Foundation can sign them (see `docs/code-signing.md`).

## Making a release

1. In a pull request, bump `version` in `Cargo.toml` (and the line at the top of
   `config.example.toml`), then run `cargo update -p ipswatch --offline` to update `Cargo.lock`.
   Merge it once CI passes.
2. Tag the merge commit and push the tag:
   ```
   git checkout main
   git pull
   git tag v1.2.3
   git push origin v1.2.3
   ```
3. The workflow checks that the tag matches `Cargo.toml` and runs the tests. It then builds the
   exes, the installer, the Linux CLI (`ipswatch-cli-linux-x86_64`) and the SHA-256 files, signs
   the Windows files once signing is set up, and creates a **draft** release.
4. When signing is set up, approve the two signing requests in SignPath (programs, then
   installer) while the workflow waits.
5. Write the release notes in the draft, check the files, and press **Publish**.

## Setting up signing (once SignPath Foundation has accepted the project)

Until these are set, the workflow builds and drafts unsigned releases.

In SignPath:

- Project slug: `ipswatch` (any slug works; it goes in the repository variable below).
- Signing policy: `release-signing`, with manual approval, and the GitHub trusted build system
  linked to this repository.
- Two artifact configurations:
  - `programs`:
    ```xml
    <artifact-configuration xmlns="http://signpath.io/artifact-configuration/v1">
      <zip-file>
        <pe-file path="IPSWatch.exe"><authenticode-sign/></pe-file>
        <pe-file path="ipswatch-cli.exe"><authenticode-sign/></pe-file>
      </zip-file>
    </artifact-configuration>
    ```
  - `installer`:
    ```xml
    <artifact-configuration xmlns="http://signpath.io/artifact-configuration/v1">
      <zip-file>
        <pe-file path="IPSWatch-Setup.exe"><authenticode-sign/></pe-file>
      </zip-file>
    </artifact-configuration>
    ```
- A CI user with an API token that can submit signing requests to the project.

In GitHub (Settings → Secrets and variables → Actions):

| Kind | Name | Value |
| --- | --- | --- |
| Secret | `SIGNPATH_API_TOKEN` | the CI user's API token |
| Variable | `SIGNPATH_ORGANIZATION_ID` | the SignPath organization ID |
| Variable | `SIGNPATH_PROJECT_SLUG` | `ipswatch` |
| Variable | `SIGNPATH_POLICY_SLUG` | `release-signing` |

Setting `SIGNPATH_ORGANIZATION_ID` is what switches signing on.

The installer's uninstaller (`unins000.exe`) is not signed: Inno Setup can only sign it while
compiling, and the signing key never leaves SignPath.
