import "next-auth";

type InventoryUserRole = string;
type InventoryAuthProvider = string;

declare module "next-auth" {
  interface User {
    role?: InventoryUserRole;
    authProvider?: InventoryAuthProvider;
    sessionVersion?: number;
    externalEmailVerified?: boolean;
    externalGroups?: string[];
  }

  interface Session {
    user: {
      id: string;
      role: InventoryUserRole;
      authProvider: InventoryAuthProvider;
      sessionVersion: number;
      externalEmailVerified: boolean;
      /** IdP groups captured at sign-in for opt-in auto-provision role mapping. */
      externalGroups?: string[];
      name?: string | null;
      email?: string | null;
      image?: string | null;
    };
  }
}

declare module "next-auth/jwt" {
  interface JWT {
    rememberMe?: boolean;
    userId?: string;
    role?: InventoryUserRole;
    authProvider?: InventoryAuthProvider;
    sessionVersion?: number;
    externalEmailVerified?: boolean;
    externalGroups?: string[];
    /** Compatibility with sessions issued before external providers were generalized. */
    auth0EmailVerified?: boolean;
  }
}
