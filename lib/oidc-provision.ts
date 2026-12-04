import "server-only";

import { hash } from "bcryptjs";
import { and, eq } from "drizzle-orm";
import { randomBytes } from "node:crypto";

import {
  accessRoles,
  organizationMemberships,
  organizations,
  users,
  type UserRecord,
} from "@/db/schema";
import {
  extractIdpGroupsFromProfile,
  getOidcAutoProvisionConfig,
  resolveOidcAutoProvisionRoleKey,
  type OidcAutoProvisionConfig,
} from "@/lib/auth-provider-config";
import { db } from "@/lib/db";

export function displayNameFromExternalProfile(options: {
  email: string;
  name?: string | null;
  profile?: Record<string, unknown> | null;
  nameClaim?: string;
}) {
  const claim = options.nameClaim || "name";
  const fromClaim = options.profile?.[claim];
  if (typeof fromClaim === "string" && fromClaim.trim()) {
    return fromClaim.trim().slice(0, 160);
  }
  if (options.name?.trim()) return options.name.trim().slice(0, 160);
  const localPart = options.email.split("@")[0]?.trim();
  return (localPart || options.email).slice(0, 160);
}

/** True when ROLE uses at least one IdP group → role mapping entry. */
function hasGroupRoleMappings(config: OidcAutoProvisionConfig) {
  return config.roleMappings.some((entry) => entry.groups.length > 0);
}

async function resolveProvisionOrganization(config: OidcAutoProvisionConfig) {
  if (config.organizationId) {
    const [organization] = await db
      .select({ id: organizations.id })
      .from(organizations)
      .where(eq(organizations.id, config.organizationId))
      .limit(1);
    return organization ?? null;
  }
  if (config.organizationSlug) {
    const [organization] = await db
      .select({ id: organizations.id })
      .from(organizations)
      .where(eq(organizations.slug, config.organizationSlug))
      .limit(1);
    return organization ?? null;
  }
  return null;
}

async function roleExistsForOrganization(
  organizationId: string,
  roleKey: string,
) {
  const [role] = await db
    .select({ key: accessRoles.key })
    .from(accessRoles)
    .where(
      and(
        eq(accessRoles.organizationId, organizationId),
        eq(accessRoles.key, roleKey),
      ),
    )
    .limit(1);
  return Boolean(role);
}

function resolveProvisionRoleKey(
  config: OidcAutoProvisionConfig,
  options: {
    groups?: readonly string[] | null;
    profile?: Record<string, unknown> | null;
  },
) {
  const idpGroups =
    options.groups && options.groups.length > 0
      ? [...options.groups]
      : extractIdpGroupsFromProfile(options.profile, config.groupClaim);
  return resolveOidcAutoProvisionRoleKey(config.roleMappings, idpGroups);
}

async function syncMembershipRole(options: {
  organizationId: string;
  user: UserRecord;
  currentRoleKey: string;
  nextRoleKey: string;
  actor: string;
}): Promise<UserRecord | null> {
  const { organizationId, user, currentRoleKey, nextRoleKey, actor } = options;
  if (nextRoleKey === currentRoleKey) return user;

  const roleOk = await roleExistsForOrganization(organizationId, nextRoleKey);
  if (!roleOk) {
    console.error(
      "[oidc-auto-provision] role key missing for organization; leave existing role unchanged:",
      nextRoleKey,
    );
    return user;
  }

  const now = new Date();
  try {
    await db.transaction(async (transaction) => {
      await transaction
        .update(organizationMemberships)
        .set({
          roleKey: nextRoleKey,
          updatedAt: now,
        })
        .where(
          and(
            eq(organizationMemberships.organizationId, organizationId),
            eq(organizationMemberships.userId, user.id),
          ),
        );

      await transaction
        .update(users)
        .set({
          role: nextRoleKey,
          updatedBy: actor,
          updatedAt: now,
        })
        .where(eq(users.id, user.id));
    });
  } catch (error) {
    console.error("[oidc-auto-provision] role sync failed:", error);
    return null;
  }

  return {
    ...user,
    role: nextRoleKey,
    updatedBy: actor,
    updatedAt: now,
  };
}

/**
 * When AUTH_OIDC_AUTO_PROVISION is enabled and the IdP verified the email,
 * ensure a local user + configured org membership exist. Idempotent and
 * race-safe via unique email / membership conflict handling.
 *
 * Role comes from AUTH_OIDC_AUTO_PROVISION_ROLE: a fixed key, or an IdP
 * group map (highest listed match wins). When a group map is configured,
 * later verified logins re-resolve the role from session `externalGroups`
 * and update membership (and users.role mirror) only when it differs.
 * Fixed ROLE (no group mappings) never overwrites an existing membership
 * role — admin edits stick. Never reactivates inactive users. Never invents
 * orgs/roles. Groups refresh when the JWT is re-issued with a profile
 * (typically at sign-in), not on every silent JWT refresh.
 */
export async function resolveOidcAutoProvisionedUser(options: {
  email: string;
  name?: string | null;
  emailVerified: boolean;
  profile?: Record<string, unknown> | null;
  /** IdP groups from the JWT/session (preferred over re-reading profile). */
  groups?: readonly string[] | null;
}): Promise<UserRecord | null> {
  const config = getOidcAutoProvisionConfig();
  if (!config.enabled) return null;
  if (options.emailVerified !== true) return null;

  const email = options.email.trim().toLowerCase();
  if (!email) return null;

  const [existing] = await db
    .select()
    .from(users)
    .where(eq(users.email, email))
    .limit(1);

  if (existing && !existing.isActive) {
    console.error(
      "[oidc-auto-provision] refusing inactive user:",
      email,
    );
    return null;
  }

  const organization = await resolveProvisionOrganization(config);
  if (!organization) {
    console.error(
      "[oidc-auto-provision] organization not found; check AUTH_OIDC_AUTO_PROVISION_ORG_ID / ORG_SLUG",
    );
    // Existing active users with other memberships must keep working even when
    // the auto-provision target org is misconfigured.
    return existing?.isActive ? existing : null;
  }

  const actor = "oidc-auto-provision";

  // Membership already linked to the target org.
  if (existing) {
    const [membership] = await db
      .select({
        userId: organizationMemberships.userId,
        roleKey: organizationMemberships.roleKey,
      })
      .from(organizationMemberships)
      .where(
        and(
          eq(organizationMemberships.organizationId, organization.id),
          eq(organizationMemberships.userId, existing.id),
        ),
      )
      .limit(1);

    if (membership) {
      // Fixed ROLE: preserve admin overrides; do not overwrite on every login.
      if (!hasGroupRoleMappings(config)) {
        return existing;
      }

      const roleKey = resolveProvisionRoleKey(config, options);
      if (!roleKey) {
        // No match and no fallback: leave existing role (do not strip membership).
        console.error(
          "[oidc-auto-provision] no AUTH_OIDC_AUTO_PROVISION_ROLE match for IdP groups; leave existing role unchanged:",
          email,
          membership.roleKey,
        );
        return existing;
      }

      if (roleKey === membership.roleKey) {
        return existing;
      }

      return syncMembershipRole({
        organizationId: organization.id,
        user: existing,
        currentRoleKey: membership.roleKey,
        nextRoleKey: roleKey,
        actor,
      });
    }
  }

  const roleKey = resolveProvisionRoleKey(config, options);
  if (!roleKey) {
    console.error(
      "[oidc-auto-provision] no AUTH_OIDC_AUTO_PROVISION_ROLE match for IdP groups; refuse provision",
    );
    return existing?.isActive ? existing : null;
  }

  const roleOk = await roleExistsForOrganization(organization.id, roleKey);
  if (!roleOk) {
    console.error(
      "[oidc-auto-provision] role key missing for organization:",
      roleKey,
    );
    return existing?.isActive ? existing : null;
  }

  const displayName = displayNameFromExternalProfile({
    email,
    name: options.name,
    profile: options.profile,
    nameClaim: config.nameClaim,
  });

  try {
    return await db.transaction(async (transaction) => {
      let user = existing;
      if (!user) {
        const passwordHash = await hash(
          randomBytes(32).toString("base64url"),
          12,
        );
        const [created] = await transaction
          .insert(users)
          .values({
            email,
            name: displayName,
            passwordHash,
            role: roleKey,
            createdBy: actor,
            updatedBy: actor,
          })
          .onConflictDoNothing({ target: users.email })
          .returning();
        if (created) {
          user = created;
        } else {
          const [concurrent] = await transaction
            .select()
            .from(users)
            .where(eq(users.email, email))
            .limit(1);
          user = concurrent;
        }
      }

      if (!user) return null;
      if (!user.isActive) return null;

      await transaction
        .insert(organizationMemberships)
        .values({
          organizationId: organization.id,
          userId: user.id,
          roleKey,
          createdBy: actor,
        })
        .onConflictDoNothing({
          target: [
            organizationMemberships.organizationId,
            organizationMemberships.userId,
          ],
        });

      return user;
    });
  } catch (error) {
    console.error("[oidc-auto-provision] failed:", error);
    return null;
  }
}
