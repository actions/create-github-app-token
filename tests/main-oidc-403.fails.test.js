import { mockOidcInstallationError, OIDC_OWNER_ENV, test } from "./main.js";

// Verify a 403 preserves the original error without printing decoded claims.
await test(mockOidcInstallationError(403), OIDC_OWNER_ENV);
