import { betterAuth } from "better-auth";
import { Pool } from "pg";

// Better Auth server instance. Sign-in is optional and open to any Google
// account; sessions are stored in the project's Postgres database (the same
// instance the API uses). Configuration comes from the environment:
//   DATABASE_URL          - Postgres connection string
//   GOOGLE_CLIENT_ID/SECRET - the Google OAuth client
//   BETTER_AUTH_SECRET    - signs/encrypts session data
//   BETTER_AUTH_URL       - the app's base URL (for OAuth callbacks)
export const auth = betterAuth({
  database: new Pool({
    connectionString: process.env.DATABASE_URL,
  }),
  socialProviders: {
    google: {
      clientId: process.env.GOOGLE_CLIENT_ID as string,
      clientSecret: process.env.GOOGLE_CLIENT_SECRET as string,
    },
  },
});
