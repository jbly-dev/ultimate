# Ultimate for Pi Roam — Mac branch

In **Settings → Plugins → Add plugin**, paste:

```text
https://github.com/jbly-dev/ultimate@mac-resource-guards
```

Review and confirm the full suite. The Pi Roam server needs Git and npm on its PATH. Do not install a second copy alongside existing `ultimate.*` plugins. Updates follow this branch from the Plugins page, not `npx ultimate`.

**Before installing:** this changes the Pi you add it to. Plugins run with your account's permissions. [Setup](plugins/setup/README.md) provides Ultimate Home and, once a model is available, creates an assistant with Admin access across that Pi. Removing the plugin source alone does not revoke that access. If removing, also check the Pi's Share settings and revoke the assistant's Admin role after the plugins are off. A Pi previously disabled with `ultimate undo` retains that choice.

**Mac watchdog:** optional, not compiled by Add plugin. To enable it, check out this branch on the Mac that runs Pi Roam, review and run `scripts/mac-guard` with Apple's Command Line Tools installed, then restart that Pi. See [limits and cleanup](plugins/crew/README.md#native-mac-watchdog-optional). This install does not patch Pi Roam, add a login service, or install the `ultimate` command.

This is the Git install package, not the development checkout. [Source, tests and packaging](https://github.com/jbly-dev/ultimate/tree/mac-resource-guards-source).
