import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

import {
  extractIdpGroupsFromProfile,
  getAuthProviderConfiguration,
  getOidcAutoProvisionConfig,
  getPublicAuthOptions,
  parseOidcAutoProvisionRole,
  resolveOidcAutoProvisionRoleKey,
  validateAuthProviderEnvironment,
  validateOidcAutoProvisionConfig,
} from "../lib/auth-provider-config.ts";

test("password login remains the backward-compatible default", () => {
  assert.deepEqual(getAuthProviderConfiguration({}), {
    passwordEnabled: true,
    auth0: null,
    oidc: null,
    supabase: null,
    externalProviders: [],
  });
});

test("Auth0 and a generic OIDC provider can be enabled together", () => {
  const configuration = getAuthProviderConfiguration({
    AUTH0_CLIENT_ID: "auth0-client",
    AUTH0_CLIENT_SECRET: "auth0-secret",
    AUTH0_DOMAIN: "tenant.eu.auth0.com",
    AUTH_OIDC_PROVIDER_ID: "supabase",
    AUTH_OIDC_PROVIDER_NAME: "Supabase",
    AUTH_OIDC_ISSUER: "https://project.supabase.co/auth/v1/",
    AUTH_OIDC_CLIENT_ID: "supabase-client",
    AUTH_OIDC_CLIENT_SECRET: "supabase-secret",
  });

  assert.equal(configuration.passwordEnabled, true);
  assert.equal(configuration.auth0?.issuer, "https://tenant.eu.auth0.com");
  assert.equal(
    configuration.oidc?.issuer,
    "https://project.supabase.co/auth/v1/",
  );
  assert.equal(configuration.oidc?.scopes, "openid email profile");
  assert.deepEqual(configuration.externalProviders, [
    { id: "auth0", name: "Auth0" },
    { id: "supabase", name: "Supabase" },
  ]);
});

test("OIDC issuer preserves a trailing slash from discovery (Authentik)", () => {
  const withSlash = getAuthProviderConfiguration({
    AUTH_OIDC_ISSUER: "https://auth.example.com/application/o/instock/",
    AUTH_OIDC_CLIENT_ID: "client",
    AUTH_OIDC_CLIENT_SECRET: "secret",
  });
  assert.equal(
    withSlash.oidc?.issuer,
    "https://auth.example.com/application/o/instock/",
  );

  const collapsed = getAuthProviderConfiguration({
    AUTH_OIDC_ISSUER: "https://auth.example.com/application/o/instock///",
    AUTH_OIDC_CLIENT_ID: "client",
    AUTH_OIDC_CLIENT_SECRET: "secret",
  });
  assert.equal(
    collapsed.oidc?.issuer,
    "https://auth.example.com/application/o/instock/",
  );

  const withoutSlash = getAuthProviderConfiguration({
    AUTH_OIDC_ISSUER: "https://auth.example.com/application/o/instock",
    AUTH_OIDC_CLIENT_ID: "client",
    AUTH_OIDC_CLIENT_SECRET: "secret",
  });
  assert.equal(
    withoutSlash.oidc?.issuer,
    "https://auth.example.com/application/o/instock",
  );
});

test("incomplete or unsafe OIDC configuration fails validation", () => {
  const incomplete = validateAuthProviderEnvironment({
    AUTH_OIDC_ISSUER: "https://identity.example.com",
  });
  assert.match(incomplete.errors.join(" "), /OIDC configuration is incomplete/);

  const unsafe = validateAuthProviderEnvironment({
    AUTH_OIDC_PROVIDER_ID: "Auth Provider",
    AUTH_OIDC_ISSUER: "http://identity.example.com",
    AUTH_OIDC_CLIENT_ID: "client",
    AUTH_OIDC_CLIENT_SECRET: "secret",
    AUTH_OIDC_SCOPES: "openid profile",
  });
  assert.match(unsafe.errors.join(" "), /AUTH_OIDC_PROVIDER_ID/);
  assert.match(unsafe.errors.join(" "), /must use HTTPS/);
  assert.match(unsafe.errors.join(" "), /must include both openid and email/);
  assert.equal(unsafe.configuration.oidc, null);
});

test("a deployment cannot disable every login method", () => {
  const disabled = validateAuthProviderEnvironment({
    AUTH_PASSWORD_ENABLED: "false",
  });
  assert.match(
    disabled.errors.join(" "),
    /At least one authentication provider must be enabled/,
  );

  const externalOnly = validateAuthProviderEnvironment({
    AUTH_PASSWORD_ENABLED: "false",
    AUTH_OIDC_PROVIDER_ID: "supabase",
    AUTH_OIDC_PROVIDER_NAME: "Supabase",
    AUTH_OIDC_ISSUER: "https://project.supabase.co/auth/v1",
    AUTH_OIDC_CLIENT_ID: "client",
    AUTH_OIDC_CLIENT_SECRET: "secret",
  });
  assert.deepEqual(externalOnly.errors, []);
  assert.equal(externalOnly.configuration.passwordEnabled, false);
  assert.deepEqual(externalOnly.configuration.externalProviders, [
    { id: "supabase", name: "Supabase" },
  ]);
});

test("the login page delegates configured providers to Auth.js", async () => {
  const [auth, loginForm, sessionTypes] = await Promise.all([
    readFile(new URL("../auth.ts", import.meta.url), "utf8"),
    readFile(new URL("../components/login-form.tsx", import.meta.url), "utf8"),
    readFile(new URL("../types/next-auth.d.ts", import.meta.url), "utf8"),
  ]);

  assert.match(auth, /type: "oidc"/);
  assert.match(auth, /checks: \["pkce", "state", "nonce"\]/);
  assert.match(auth, /externalProviderIds\.has\(account\.provider\)/);
  assert.match(loginForm, /externalProviders\.map/);
  assert.match(loginForm, /signIn\(providerId/);
  assert.match(sessionTypes, /externalEmailVerified/);
});

test("OIDC auto-provision is opt-in and requires org targeting when enabled", () => {
  assert.deepEqual(getOidcAutoProvisionConfig({}), {
    enabled: false,
    organizationId: "",
    organizationSlug: "",
    roleKey: "viewer",
    roleMappings: [{ roleKey: "viewer", groups: [] }],
    groupClaim: "groups",
    nameClaim: "name",
  });
  assert.deepEqual(validateOidcAutoProvisionConfig({}), []);
  assert.deepEqual(
    validateOidcAutoProvisionConfig({ AUTH_OIDC_AUTO_PROVISION: "false" }),
    [],
  );

  const missingOrg = validateOidcAutoProvisionConfig({
    AUTH_OIDC_AUTO_PROVISION: "true",
  });
  assert.match(missingOrg.join(" "), /ORG_ID or AUTH_OIDC_AUTO_PROVISION_ORG_SLUG/);

  const badId = validateOidcAutoProvisionConfig({
    AUTH_OIDC_AUTO_PROVISION: "true",
    AUTH_OIDC_AUTO_PROVISION_ORG_ID: "not-a-uuid",
  });
  assert.match(badId.join(" "), /must be a UUID/);

  const ok = validateAuthProviderEnvironment({
    AUTH_PASSWORD_ENABLED: "true",
    AUTH_OIDC_AUTO_PROVISION: "true",
    AUTH_OIDC_AUTO_PROVISION_ORG_ID: "00000000-0000-4000-8000-000000000001",
    AUTH_OIDC_AUTO_PROVISION_ROLE: "viewer",
  });
  assert.deepEqual(ok.errors, []);
  assert.deepEqual(
    getOidcAutoProvisionConfig({
      AUTH_OIDC_AUTO_PROVISION: "true",
      AUTH_OIDC_AUTO_PROVISION_ORG_SLUG: "Home",
      AUTH_OIDC_AUTO_PROVISION_ROLE: "Editor",
      AUTH_OIDC_AUTO_PROVISION_NAME_CLAIM: "preferred_username",
    }),
    {
      enabled: true,
      organizationId: "",
      organizationSlug: "home",
      roleKey: "editor",
      roleMappings: [{ roleKey: "editor", groups: [] }],
      groupClaim: "groups",
      nameClaim: "preferred_username",
    },
  );
});

test("OIDC auto-provision ROLE maps IdP groups with highest listed precedence", () => {
  const mapped = parseOidcAutoProvisionRole(
    "admin:inventory-admins|ops,editor:inventory-editors,viewer",
  );
  assert.deepEqual(mapped.errors, []);
  assert.deepEqual(mapped.mappings, [
    { roleKey: "admin", groups: ["inventory-admins", "ops"] },
    { roleKey: "editor", groups: ["inventory-editors"] },
    { roleKey: "viewer", groups: [] },
  ]);
  assert.equal(
    resolveOidcAutoProvisionRoleKey(mapped.mappings, [
      "inventory-editors",
      "inventory-admins",
    ]),
    "admin",
  );
  assert.equal(
    resolveOidcAutoProvisionRoleKey(mapped.mappings, ["inventory-editors"]),
    "editor",
  );
  assert.equal(
    resolveOidcAutoProvisionRoleKey(mapped.mappings, ["unrelated"]),
    "viewer",
  );
  assert.equal(
    resolveOidcAutoProvisionRoleKey(
      parseOidcAutoProvisionRole("admin:admins,editor:editors").mappings,
      ["nobody"],
    ),
    null,
  );
  assert.deepEqual(
    extractIdpGroupsFromProfile(
      { groups: ["a", "b", "a"] },
      "groups",
    ),
    ["a", "b"],
  );
  assert.deepEqual(
    extractIdpGroupsFromProfile({ groups: "ops inventory-admins" }, "groups"),
    ["ops", "inventory-admins"],
  );

  const config = getOidcAutoProvisionConfig({
    AUTH_OIDC_AUTO_PROVISION_ROLE:
      "admin:inventory-admins,editor:inventory-editors,viewer",
    AUTH_OIDC_AUTO_PROVISION_GROUP_CLAIM: "groups",
  });
  assert.equal(config.roleKey, "viewer");
  assert.equal(config.groupClaim, "groups");
  assert.equal(config.roleMappings[0].roleKey, "admin");
});

test("identity resolution wires optional OIDC auto-provision", async () => {
  const [apiAuth, docs, envExample] = await Promise.all([
    readFile(new URL("../lib/api-auth.ts", import.meta.url), "utf8"),
    readFile(new URL("../AUTHPROVIDERS.md", import.meta.url), "utf8"),
    readFile(new URL("../.env.example", import.meta.url), "utf8"),
  ]);
  assert.match(apiAuth, /resolveOidcAutoProvisionedUser/);
  assert.match(apiAuth, /AUTH_OIDC_AUTO_PROVISION/);
  assert.match(apiAuth, /externalGroups/);
  assert.match(docs, /AUTH_OIDC_AUTO_PROVISION/);
  assert.match(docs, /single-tenant/);
  assert.match(docs, /Group-mapped ROLE/);
  assert.match(docs, /Fixed ROLE/);
  assert.match(docs, /silent JWT refresh/);
  assert.match(envExample, /AUTH_OIDC_AUTO_PROVISION=false/);
  assert.match(envExample, /syncs membership role/);
});

test("native provider metadata is deployment-specific and contains no credentials", () => {
  const konglomerat = {
    AUTH_PASSWORD_ENABLED: "false", AUTH_OIDC_PROVIDER_ID: "konglomerat",
    AUTH_OIDC_PROVIDER_NAME: "Konglomerat", AUTH_OIDC_ISSUER: "https://identity.example.com",
    AUTH_OIDC_CLIENT_ID: "private-client", AUTH_OIDC_CLIENT_SECRET: "private-secret",
  };
  assert.deepEqual(getPublicAuthOptions(konglomerat), {
    passwordEnabled: false, browserSignIn: true, providers: [{ id: "konglomerat", name: "Konglomerat" }],
  });
  assert.deepEqual(getPublicAuthOptions({}), { passwordEnabled: true, browserSignIn: false, providers: [] });
  assert.deepEqual(getPublicAuthOptions({ ...konglomerat, AUTH_OIDC_PROVIDER_NAME: "Another organization" }).providers,
    [{ id: "konglomerat", name: "Another organization" }]);
  assert.deepEqual(getPublicAuthOptions({ AUTH_OIDC_PROVIDER_NAME: "Konglomerat" }).providers, []);
});
