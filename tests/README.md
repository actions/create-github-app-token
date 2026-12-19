# Tests

Add one test file per scenario. You can run them in isolation with:

```
node tests/post-token-set.test.js
```

All tests are run together in [tests/index.js](index.js), which can be executed with Node's built-in test runner

```
node --test tests/index.js
```

or with npm

```
npm test
```

## How the tests work

The runner imports each scenario to read its expected exit code, then runs the file in a separate Node.js process. It compares stdout and stderr with their [snapshots](index.js.snapshot) even when a stream is empty. It checks the exit code separately, so updating snapshots never changes the expected exit code.

To update snapshots after an intentional change:

```
node --test --test-update-snapshots tests/index.js
```

## How to add a new test

Give the file a descriptive name ending in `.test.js`. Start with a brief comment describing the expected behavior. Export the scenario and pass `import.meta` so the helper runs the action only when Node executes the file directly.

```js
// Verify `main` exits with an error when neither `client-id` nor `app-id` is set.
import { testInputs } from "./main.js";

export default await testInputs(import.meta, {
  expectedExitCode: 1,
  messageOnly: true,
  env: { "INPUT_CLIENT-ID": "", "INPUT_APP-ID": "" },
});
```

The expected exit code defaults to `0`, including when the action retries successfully or [logs a warning](post-revoke-token-fail-response.test.js). Set `expectedExitCode: 1` only when the step should fail. Don't reset the action's exit code.

- Use [testInputs](main-missing-private-key.test.js) for validation without API requests. `messageOnly` keeps error output free of stack traces.
- Use [test](main-enterprise-only-success.test.js) for the main step with mocked requests. Installation lookup and token creation succeed by default. Use `setup` to [queue an error before a retry](main-enterprise-fail-response.test.js) or [override token creation](main-oidc-401-access-token.test.js).
- Use [testPost](post-token-set.test.js) for token revocation. Set `revokeStatus` when you expect a revocation request, and `revokeBody` when the response needs a body.
- Override environment defaults in `env`. Use `undefined` to unset a variable. Keep side effects inside `setup` so importing the file doesn't change the runner.

### OIDC scenarios

- To authenticate with GitHub Actions OIDC instead of a private key, use `OIDC_ENV` in `env`, as in [the OIDC permissions scenario](main-oidc-token-permissions-set.test.js).
- Use `OIDC_JWT_ENV` for a mock token with decodable claims, or `OIDC_OWNER_ENV` for the same token with an explicit owner.
