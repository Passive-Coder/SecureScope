"use client";

import { signIn, signOut, useSession } from "@/lib/auth-client";

// Optional, server-verified Google sign-in for the dashboard, powered by
// Better Auth. Identity comes from a Better Auth session (a Google-verified,
// DB-backed session cookie) - not a token decoded in the browser.

function GoogleGlyph() {
  return (
    <svg viewBox="0 0 18 18" width="16" height="16" aria-hidden="true">
      <path
        fill="#4285F4"
        d="M17.64 9.2c0-.64-.06-1.25-.16-1.84H9v3.48h4.84a4.14 4.14 0 0 1-1.8 2.72v2.26h2.92c1.71-1.57 2.68-3.89 2.68-6.62z"
      />
      <path
        fill="#34A853"
        d="M9 18c2.43 0 4.47-.8 5.96-2.18l-2.92-2.26c-.8.54-1.83.86-3.04.86-2.34 0-4.32-1.58-5.03-3.7H.96v2.33A9 9 0 0 0 9 18z"
      />
      <path
        fill="#FBBC05"
        d="M3.97 10.72a5.41 5.41 0 0 1 0-3.44V4.95H.96a9 9 0 0 0 0 8.1l3.01-2.33z"
      />
      <path
        fill="#EA4335"
        d="M9 3.58c1.32 0 2.5.45 3.44 1.35l2.58-2.58A9 9 0 0 0 .96 4.95l3.01 2.33C4.68 5.16 6.66 3.58 9 3.58z"
      />
    </svg>
  );
}

export function GoogleLogin() {
  const { data: session, isPending } = useSession();

  // Avoid a flash of the sign-in button while the session is resolving.
  if (isPending) return null;

  const user = session?.user;
  if (user) {
    return (
      <div className="user-chip" title={user.email ?? user.name ?? undefined}>
        {user.image ? (
          // eslint-disable-next-line @next/next/no-img-element
          <img
            className="user-avatar"
            src={user.image}
            alt=""
            referrerPolicy="no-referrer"
          />
        ) : (
          <span className="user-avatar user-avatar-fallback">
            {(user.name ?? "?").charAt(0).toUpperCase()}
          </span>
        )}
        <span className="user-name">{user.name ?? user.email}</span>
        <button
          type="button"
          className="user-signout"
          onClick={() => signOut()}
        >
          Sign out
        </button>
      </div>
    );
  }

  return (
    <button
      type="button"
      className="google-signin-btn"
      onClick={() => signIn.social({ provider: "google", callbackURL: "/" })}
    >
      <GoogleGlyph />
      <span>Sign in with Google</span>
    </button>
  );
}
