// A 401 during token revocation produces a warning that includes the error message without failing the post step.
import { testPost } from "./post.js";

export default await testPost(import.meta, {
  expectedExitCode: 0,
  revokeStatus: 401,
  revokeBody: "Bad credentials",
});
