// Use a declared enterprise permission from the generated schema to verify
// enterprise token requests forward permission inputs to token creation.
import { test } from "./main.js";

export default await test(import.meta, {
  env: {
    INPUT_ENTERPRISE: "test-enterprise",
    "INPUT_PERMISSION-ENTERPRISE-CUSTOM-PROPERTIES-FOR-ORGANIZATIONS": "read",
  },
});
