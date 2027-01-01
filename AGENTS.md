# Development

After making any change in this repository, including documentation and configuration edits, run `scripts/dev-install.sh` before handing the work back. Check that the menu Version line contains `-dev.` and leave the dev build running so the user can test it. Test app changes in the running build. For CLI tests, use the dev CLI path printed by the script.

After you push a release tag `vX.Y.Z`, wait for the Release workflow to finish. Use `gh run watch` or `gh run list --workflow release.yml`. Then run `brew update && brew upgrade --cask zeemrx0/tap/agent-switch`. If Homebrew says the cask is already up to date, quit the dev app and run `open "$HOME/Applications/Agent Switch.app"`. Check that the menu Version line shows the plain release version.

Run tests with `cargo test --workspace`.
