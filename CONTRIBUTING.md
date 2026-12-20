# Contributing

Initial setup

```console
npm install
```

Run tests locally

```console
npm test
```

Learn more about how the tests work in [tests/README.md](tests/README.md).

## Pull request titles

Use the [Conventional Commits format](https://www.conventionalcommits.org/en/v1.0.0/#summary) for your pull request title. GitHub uses the title as the squash commit subject.

Editing the title reruns the check against [this repository’s rules](https://github.com/actions/create-github-app-token/rules/29945864).

For routine production dependency updates, use `deps:`. If the update fixes a bug in the action, describe the fix with `fix(deps):`. Either prefix triggers a patch release on `main`.
