# Development

After any code change, run `scripts/dev-install.sh` and test the change in the running dev build. Check that the menu Version line contains `-dev.`. For CLI tests, use the dev CLI path printed by the script. Passing tests alone is not enough.

After you push a release tag `vX.Y.Z`, wait for the Release workflow to finish. Use `gh run watch` or `gh run list --workflow release.yml`. Then run `brew update && brew upgrade --cask zeemrx0/tap/agent-switch`. If Homebrew says the cask is already up to date, quit the dev app and run `open "$HOME/Applications/Agent Switch.app"`. Check that the menu Version line shows the plain release version.

Run tests with `cargo test --workspace`.
