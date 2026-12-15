import {
  mockOidcInstallationError,
  mockOidcToken,
  OIDC_CLAIMS,
  OIDC_OWNER_ENV,
  test,
} from "./main.js";

// A lookup 401 should log the claims with runner command prefixes escaped in keys and values.
await test(mockOidcInstallationError(401), {
  ...OIDC_OWNER_ENV,
  OIDC_TEST_TOKEN: mockOidcToken(
    JSON.stringify({
      ...OIDC_CLAIMS,
      workflow: "Build ##[one] and ##[two]",
      "repo_property_##[label]": "example",
    }),
  ),
});
