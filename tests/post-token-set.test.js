// The post step revokes the unexpired token saved by the main step.
import { testPost } from "./post.js";

export default await testPost(import.meta, { revokeStatus: 204 });
