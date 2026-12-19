// A 401 during token revocation produces a warning without failing the post step.
import { testPost } from "./post.js";

export default await testPost(import.meta, { expectedExitCode: 0, revokeStatus: 401 });
