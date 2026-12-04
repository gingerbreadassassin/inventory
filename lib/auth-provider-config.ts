export type AuthEnvironment = Record<string, string | undefined>;

export type OidcAutoProvisionRoleMapping = {
  /** Local access role key. Entries are ordered highest privilege first. */
  roleKey: string;
  /**
   * IdP group names that grant this role. Empty means unconditional fallback
   * used only when no group-mapped entry matches.
   */
  groups: string[];
};

export type OidcAutoProvisionConfig = {
  enabled: boolean;
  organizationId: string;
  organizationSlug: string;
  /**
   * Plain fixed role when ROLE has no group mappings. Prefer
   * `resolveOidcAutoProvisionRoleKey` when IdP groups are available.
   */
  roleKey: string;
  /** Parsed ROLE map; declaration order = privilege precedence (highest first). */
  roleMappings: OidcAutoProvisionRoleMapping[];
  /** Profile/token claim that holds IdP groups (Authentik: `groups`). */
  groupClaim: string;
  nameClaim: string;
};

const roleKeyPattern = /^[a-z][a-z0-9_-]{0,63}$/;

/**
 * Parse AUTH_OIDC_AUTO_PROVISION_ROLE.
 *
 * Forms:
 * - `viewer` — fixed role for every provisioned user
 * - `admin:idp-admins|ops,editor:idp-editors,viewer` — group map; first match
 *   wins (list highest privilege first). A bare role key is the no-match
 *   fallback.
 */
export function parseOidcAutoProvisionRole(
  raw: string,
): { mappings: OidcAutoProvisionRoleMapping[]; errors: string[] } {
  const trimmed = raw.trim();
  const value = trimmed || "viewer";
  const errors: string[] = [];
  const mappings: OidcAutoProvisionRoleMapping[] = [];

  for (const part of value.split(",").map((entry) => entry.trim()).filter(Boolean)) {
    const separator = part.indexOf(":");
    if (separator === -1) {
      const roleKey = part.toLowerCase();
      if (!roleKeyPattern.test(roleKey)) {
        errors.push(
          `AUTH_OIDC_AUTO_PROVISION_ROLE entry "${part}" is not a valid access role key.`,
        );
        continue;
      }
      mappings.push({ roleKey, groups: [] });
      continue;
    }

    const roleKey = part.slice(0, separator).trim().toLowerCase();
    const groupsRaw = part.slice(separator + 1).trim();
    if (!roleKeyPattern.test(roleKey)) {
      errors.push(
        `AUTH_OIDC_AUTO_PROVISION_ROLE entry "${part}" has an invalid role key.`,
      );
      continue;
    }
    if (!groupsRaw) {
      errors.push(
        `AUTH_OIDC_AUTO_PROVISION_ROLE entry "${part}" must list at least one IdP group after ':'.`,
      );
      continue;
    }
    const groups = [
      ...new Set(
        groupsRaw
          .split("|")
          .map((group) => group.trim())
          .filter(Boolean),
      ),
    ];
    if (groups.length === 0) {
      errors.push(
        `AUTH_OIDC_AUTO_PROVISION_ROLE entry "${part}" must list at least one IdP group after ':'.`,
      );
      continue;
    }
    mappings.push({ roleKey, groups });
  }

  if (mappings.length === 0 && errors.length === 0) {
    mappings.push({ roleKey: "viewer", groups: [] });
  }
  return { mappings, errors };
}

/** Normalize IdP group claim values from a userinfo/profile payload. */
export function extractIdpGroupsFromProfile(
  profile: Record<string, unknown> | null | undefined,
  groupClaim: string,
): string[] {
  if (!profile || !groupClaim) return [];
  const raw = profile[groupClaim];
  if (Array.isArray(raw)) {
    return [
      ...new Set(
        raw
          .filter((entry): entry is string => typeof entry === "string")
          .map((entry) => entry.trim())
          .filter(Boolean),
      ),
    ];
  }
  if (typeof raw === "string" && raw.trim()) {
    // Space- or comma-separated single claim values.
    return [
      ...new Set(
        raw
          .split(/[,\s]+/)
          .map((entry) => entry.trim())
          .filter(Boolean),
      ),
    ];
  }
  return [];
}

/**
 * Pick the highest-precedence role from ROLE mappings given IdP groups.
 * Returns null when a group map is configured and nothing matches (and no
 * fallback bare role was provided).
 */
export function resolveOidcAutoProvisionRoleKey(
  mappings: readonly OidcAutoProvisionRoleMapping[],
  idpGroups: readonly string[],
): string | null {
  if (mappings.length === 0) return null;

  const groupSet = new Set(idpGroups);
  const hasGroupMappings = mappings.some((entry) => entry.groups.length > 0);

  if (!hasGroupMappings) {
    return mappings[0]?.roleKey ?? null;
  }

  for (const entry of mappings) {
    if (entry.groups.length === 0) continue;
    if (entry.groups.some((group) => groupSet.has(group))) {
      return entry.roleKey;
    }
  }

  const fallback = mappings.find((entry) => entry.groups.length === 0);
  return fallback?.roleKey ?? null;
}

export type ExternalAuthProviderOption = {
  id: string;
  name: string;
};

type ExternalAuthProviderConfig = ExternalAuthProviderOption & {
  clientId: string;
  clientSecret: string;
  issuer: string;
  scopes?: string;
  type: "auth0" | "oidc";
};

export type AuthProviderConfiguration = {
  passwordEnabled: boolean;
  auth0: ExternalAuthProviderConfig | null;
  oidc: ExternalAuthProviderConfig | null;
  supabase: SupabaseAuthConfiguration | null;
  externalProviders: ExternalAuthProviderOption[];
};

export type SupabaseAuthConfiguration = ExternalAuthProviderOption & {
  origin: string;
  apiKey: string;
  clientId: string;
  clientSecret: string;
};

const providerIdPattern = /^[a-z][a-z0-9-]{0,31}$/;
const reservedProviderIds = new Set([
  "auth0",
  "credentials",
  "demo",
  "local",
]);

function value(environment: AuthEnvironment, name: string) {
  return environment[name]?.trim() ?? "";
}

function normalizeIssuer(issuer: string) {
  return issuer.replace(/\/+$/, "");
}

/** Preserve exact issuer shape for OIDC discovery/ID-token `iss` matching. */
function normalizeOidcIssuer(issuer: string) {
  if (!issuer) return issuer;
  if (issuer.endsWith("/")) {
    return issuer.replace(/\/+$/, "/");
  }
  return issuer;
}

function auth0Issuer(environment: AuthEnvironment) {
  const explicitIssuer = value(environment, "AUTH0_ISSUER_BASE_URL");
  if (explicitIssuer) return normalizeIssuer(explicitIssuer);

  const domain = value(environment, "AUTH0_DOMAIN").replace(
    /^https?:\/\//,
    "",
  );
  return domain ? `https://${normalizeIssuer(domain)}` : "";
}

function booleanValue(
  environment: AuthEnvironment,
  name: string,
  fallback: boolean,
) {
  const configured = value(environment, name).toLowerCase();
  if (!configured) return fallback;
  if (!["true", "false"].includes(configured)) return fallback;
  return configured === "true";
}

const provisionOrgIdPattern =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Opt-in single-tenant OIDC/Auth0 auto-provision settings. Default OFF. */
export function getOidcAutoProvisionConfig(
  environment: AuthEnvironment = process.env,
): OidcAutoProvisionConfig {
  const { mappings } = parseOidcAutoProvisionRole(
    value(environment, "AUTH_OIDC_AUTO_PROVISION_ROLE"),
  );
  const fixedOrFallback =
    mappings.find((entry) => entry.groups.length === 0)?.roleKey ??
    mappings[0]?.roleKey ??
    "viewer";

  return {
    enabled: booleanValue(environment, "AUTH_OIDC_AUTO_PROVISION", false),
    organizationId: value(environment, "AUTH_OIDC_AUTO_PROVISION_ORG_ID"),
    organizationSlug: value(
      environment,
      "AUTH_OIDC_AUTO_PROVISION_ORG_SLUG",
    ).toLowerCase(),
    roleKey: fixedOrFallback,
    roleMappings: mappings,
    groupClaim:
      value(environment, "AUTH_OIDC_AUTO_PROVISION_GROUP_CLAIM") || "groups",
    nameClaim:
      value(environment, "AUTH_OIDC_AUTO_PROVISION_NAME_CLAIM") || "name",
  };
}

/** Validate env shape when auto-provision is enabled. Does not hit the database. */
export function validateOidcAutoProvisionConfig(
  environment: AuthEnvironment = process.env,
): string[] {
  const config = getOidcAutoProvisionConfig(environment);
  if (!config.enabled) return [];

  const errors: string[] = [];
  if (!config.organizationId && !config.organizationSlug) {
    errors.push(
      "AUTH_OIDC_AUTO_PROVISION=true requires AUTH_OIDC_AUTO_PROVISION_ORG_ID or AUTH_OIDC_AUTO_PROVISION_ORG_SLUG.",
    );
  }
  if (config.organizationId && !provisionOrgIdPattern.test(config.organizationId)) {
    errors.push("AUTH_OIDC_AUTO_PROVISION_ORG_ID must be a UUID.");
  }
  const { errors: roleErrors } = parseOidcAutoProvisionRole(
    value(environment, "AUTH_OIDC_AUTO_PROVISION_ROLE"),
  );
  errors.push(...roleErrors);
  if (!config.groupClaim || !/^[A-Za-z_][A-Za-z0-9_./:-]{0,127}$/.test(config.groupClaim)) {
    errors.push(
      "AUTH_OIDC_AUTO_PROVISION_GROUP_CLAIM must be a non-empty claim name.",
    );
  }
  return errors;
}

function hasCompleteValues(...values: string[]) {
  return values.every(Boolean);
}

export function getAuthProviderConfiguration(
  environment: AuthEnvironment = process.env,
): AuthProviderConfiguration {
  const passwordEnabled = booleanValue(
    environment,
    "AUTH_PASSWORD_ENABLED",
    true,
  );

  const configuredAuth0Issuer = auth0Issuer(environment);
  const auth0ClientId = value(environment, "AUTH0_CLIENT_ID");
  const auth0ClientSecret = value(environment, "AUTH0_CLIENT_SECRET");
  const auth0 = hasCompleteValues(
    configuredAuth0Issuer,
    auth0ClientId,
    auth0ClientSecret,
  )
    ? {
        id: "auth0",
        name: "Auth0",
        type: "auth0" as const,
        issuer: configuredAuth0Issuer,
        clientId: auth0ClientId,
        clientSecret: auth0ClientSecret,
      }
    : null;

  const oidcIssuer = normalizeOidcIssuer(value(environment, "AUTH_OIDC_ISSUER"));
  const oidcClientId = value(environment, "AUTH_OIDC_CLIENT_ID");
  const oidcClientSecret = value(environment, "AUTH_OIDC_CLIENT_SECRET");
  const oidcId = value(environment, "AUTH_OIDC_PROVIDER_ID") || "oidc";
  const oidcName =
    value(environment, "AUTH_OIDC_PROVIDER_NAME") || "OpenID Connect";
  const oidcScopes =
    value(environment, "AUTH_OIDC_SCOPES") || "openid email profile";
  const oidcConfigurationIsValid =
    providerIdPattern.test(oidcId) &&
    !reservedProviderIds.has(oidcId) &&
    oidcName.length <= 64;
  const oidc =
    oidcConfigurationIsValid &&
    hasCompleteValues(oidcIssuer, oidcClientId, oidcClientSecret)
      ? {
          id: oidcId,
          name: oidcName,
          type: "oidc" as const,
          issuer: oidcIssuer,
          clientId: oidcClientId,
          clientSecret: oidcClientSecret,
          scopes: oidcScopes,
        }
      : null;

  const supabaseValues = [
    value(environment, "AUTH_SUPABASE_URL"),
    value(environment, "AUTH_SUPABASE_ANON_KEY"),
    value(environment, "AUTH_SUPABASE_CLIENT_ID"),
    value(environment, "AUTH_SUPABASE_CLIENT_SECRET"),
  ];
  const supabase = hasCompleteValues(...supabaseValues)
    ? {
        id: "supabase",
        name: value(environment, "AUTH_SUPABASE_PROVIDER_NAME") || "Supabase",
        origin: normalizeIssuer(supabaseValues[0]),
        apiKey: supabaseValues[1],
        clientId: supabaseValues[2],
        clientSecret: supabaseValues[3],
      }
    : null;

  return {
    passwordEnabled,
    auth0,
    oidc,
    supabase,
    externalProviders: [auth0, oidc, supabase].flatMap((provider) =>
      provider ? [{ id: provider.id, name: provider.name }] : [],
    ),
  };
}

function validateIssuer(name: string, issuer: string, errors: string[]) {
  if (!issuer) return;
  try {
    const parsed = new URL(issuer);
    const localHost = ["localhost", "127.0.0.1", "::1"].includes(
      parsed.hostname,
    );
    if (parsed.protocol !== "https:" && !localHost) {
      errors.push(`${name} must use HTTPS unless it points to localhost.`);
    }
    if (parsed.search || parsed.hash) {
      errors.push(`${name} must not include a query string or fragment.`);
    }
  } catch {
    errors.push(`${name} must be a valid absolute URL.`);
  }
}

export function validateAuthProviderEnvironment(
  environment: AuthEnvironment = process.env,
) {
  const errors: string[] = [];
  const passwordSetting = value(
    environment,
    "AUTH_PASSWORD_ENABLED",
  ).toLowerCase();
  if (passwordSetting && !["true", "false"].includes(passwordSetting)) {
    errors.push("AUTH_PASSWORD_ENABLED must be either true or false when set.");
  }

  const configuredAuth0Issuer = auth0Issuer(environment);
  const auth0Values = [
    value(environment, "AUTH0_CLIENT_ID"),
    value(environment, "AUTH0_CLIENT_SECRET"),
    value(environment, "AUTH0_ISSUER_BASE_URL") ||
      value(environment, "AUTH0_DOMAIN"),
  ];
  if (auth0Values.some(Boolean) && !auth0Values.every(Boolean)) {
    errors.push(
      "Auth0 configuration is incomplete; set client ID, client secret, and domain or issuer.",
    );
  }
  validateIssuer("AUTH0 issuer", configuredAuth0Issuer, errors);

  const oidcValues = [
    value(environment, "AUTH_OIDC_ISSUER"),
    value(environment, "AUTH_OIDC_CLIENT_ID"),
    value(environment, "AUTH_OIDC_CLIENT_SECRET"),
  ];
  const hasAnyOidcSetting = oidcValues.some(Boolean);
  if (hasAnyOidcSetting && !oidcValues.every(Boolean)) {
    errors.push(
      "OIDC configuration is incomplete; set AUTH_OIDC_ISSUER, AUTH_OIDC_CLIENT_ID, and AUTH_OIDC_CLIENT_SECRET.",
    );
  }

  const oidcId = value(environment, "AUTH_OIDC_PROVIDER_ID") || "oidc";
  if (hasAnyOidcSetting && !providerIdPattern.test(oidcId)) {
    errors.push(
      "AUTH_OIDC_PROVIDER_ID must start with a lowercase letter and contain at most 32 lowercase letters, numbers, or hyphens.",
    );
  }
  if (hasAnyOidcSetting && reservedProviderIds.has(oidcId)) {
    errors.push(
      "AUTH_OIDC_PROVIDER_ID is reserved; choose an ID other than auth0, credentials, demo, or local.",
    );
  }

  const oidcName = value(environment, "AUTH_OIDC_PROVIDER_NAME");
  if (oidcName.length > 64) {
    errors.push("AUTH_OIDC_PROVIDER_NAME must contain at most 64 characters.");
  }

  const scopes = (
    value(environment, "AUTH_OIDC_SCOPES") || "openid email profile"
  )
    .split(/\s+/)
    .filter(Boolean);
  if (
    hasAnyOidcSetting &&
    (!scopes.includes("openid") || !scopes.includes("email"))
  ) {
    errors.push("AUTH_OIDC_SCOPES must include both openid and email.");
  }
  validateIssuer("AUTH_OIDC_ISSUER", oidcValues[0], errors);

  const configuration = getAuthProviderConfiguration(environment);
  const supabaseKeys = ["AUTH_SUPABASE_URL", "AUTH_SUPABASE_ANON_KEY", "AUTH_SUPABASE_CLIENT_ID", "AUTH_SUPABASE_CLIENT_SECRET"];
  if (supabaseKeys.some((key) => value(environment, key)) && !configuration.supabase) {
    errors.push("Supabase configuration is incomplete; set AUTH_SUPABASE_URL, AUTH_SUPABASE_ANON_KEY, AUTH_SUPABASE_CLIENT_ID, and AUTH_SUPABASE_CLIENT_SECRET.");
  }
  const supabaseUrl = value(environment, "AUTH_SUPABASE_URL");
  validateIssuer("AUTH_SUPABASE_URL", supabaseUrl, errors);
  if (supabaseUrl) {
    try {
      const url = new URL(supabaseUrl);
      if (!["https:", "http:"].includes(url.protocol) || url.pathname !== "/" || url.username || url.password) {
        errors.push("AUTH_SUPABASE_URL must be an origin without a path or credentials.");
      }
    } catch { /* Reported by validateIssuer. */ }
  }
  if (value(environment, "AUTH_SUPABASE_PROVIDER_NAME").length > 64) {
    errors.push("AUTH_SUPABASE_PROVIDER_NAME must contain at most 64 characters.");
  }
  if (configuration.supabase && configuration.oidc?.id === "supabase") {
    errors.push("The generic OIDC provider cannot use the ID supabase while Supabase OAuth is configured.");
  }
  errors.push(...validateOidcAutoProvisionConfig(environment));
  const demoEnabled =
    value(environment, "DEMO_ACCESS_ENABLED").toLowerCase() === "true";
  if (
    !configuration.passwordEnabled &&
    !configuration.auth0 &&
    !configuration.oidc &&
    !configuration.supabase &&
    !demoEnabled
  ) {
    errors.push(
      "At least one authentication provider must be enabled. Enable password login, Auth0, OIDC, or demo access.",
    );
  }

  return { errors, configuration };
}

/** Never expose issuer credentials, API keys or OAuth client secrets to apps. */
export function getPublicAuthOptions(environment: AuthEnvironment = process.env) {
  const configuration = getAuthProviderConfiguration(environment);
  return {
    passwordEnabled: configuration.passwordEnabled,
    browserSignIn: configuration.externalProviders.length > 0,
    providers: configuration.externalProviders.map(({ id, name }) => ({ id, name })),
  };
}
