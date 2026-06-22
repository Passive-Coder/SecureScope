import { createAuthClient } from "better-auth/react";

// Browser client for Better Auth. With no baseURL it talks to the same origin
// the app is served from, which is what we want for the dashboard.
export const authClient = createAuthClient();

export const { signIn, signOut, useSession } = authClient;
