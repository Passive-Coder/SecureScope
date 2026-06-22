import { auth } from "@/lib/auth";
import { toNextJsHandler } from "better-auth/next-js";

// Better Auth mounts its sign-in, OAuth callback, and session endpoints here
// (base path /api/auth). The Google callback resolves to
// /api/auth/callback/google.
export const { GET, POST } = toNextJsHandler(auth);
