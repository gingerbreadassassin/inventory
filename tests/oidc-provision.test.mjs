import assert from "node:assert/strict";
import { afterEach, beforeEach, mock, test } from "node:test";

const ORG_ID = "00000000-0000-4000-8000-000000000001";
const USER_ID = "11111111-2222-4333-8444-555555555555";

const state = {
  users: [],
  organizations: [{ id: ORG_ID, slug: "home" }],
  roles: [{ organizationId: ORG_ID, key: "viewer" }],
  memberships: [],
};

function resetState() {
  state.users = [];
  state.organizations = [{ id: ORG_ID, slug: "home" }];
  state.roles = [{ organizationId: ORG_ID, key: "viewer" }];
  state.memberships = [];
}

const users = {
  email: { field: "email" },
  id: { field: "id" },
};
const organizations = {
  id: { field: "id" },
  slug: { field: "slug" },
};
const accessRoles = {
  organizationId: { field: "organizationId" },
  key: { field: "key" },
};
const organizationMemberships = {
  organizationId: { field: "organizationId" },
  userId: { field: "userId" },
};

const eq = (column, value) => ({ field: column.field, value });
const and = (...parts) => parts;

function applyFilters(rows, whereClause) {
  const filters = Array.isArray(whereClause) ? whereClause.flat(Infinity) : [whereClause];
  return rows.filter((row) =>
    filters.every((filter) => !filter?.field || row[filter.field] === filter.value),
  );
}

const executor = {
  select() {
    return {
      from(table) {
        const rows = () => {
          if (table === users) return state.users;
          if (table === organizations) return state.organizations;
          if (table === accessRoles) return state.roles;
          return state.memberships;
        };
        return {
          where(whereClause) {
            return {
              limit: async () => applyFilters(rows(), whereClause).slice(0, 1),
            };
          },
        };
      },
    };
  },
  insert(table) {
    return {
      values(values) {
        const run = async () => {
          if (table === users) {
            if (state.users.some((user) => user.email === values.email)) {
              return [];
            }
            const created = { id: USER_ID, isActive: true, ...values };
            state.users.push(created);
            return [created];
          }
          if (table === organizationMemberships) {
            if (
              state.memberships.some(
                (membership) =>
                  membership.organizationId === values.organizationId &&
                  membership.userId === values.userId,
              )
            ) {
              return [];
            }
            state.memberships.push(values);
            return [values];
          }
          return [];
        };
        return {
          onConflictDoNothing() {
            return {
              returning: run,
              then: (resolve, reject) => run().then(resolve, reject),
            };
          },
        };
      },
    };
  },
  update(table) {
    return {
      set(values) {
        return {
          where(whereClause) {
            const run = async () => {
              const rows =
                table === users
                  ? state.users
                  : table === organizationMemberships
                    ? state.memberships
                    : [];
              const matched = applyFilters(rows, whereClause);
              for (const row of matched) {
                Object.assign(row, values);
              }
              return matched;
            };
            return {
              returning: run,
              then: (resolve, reject) => run().then(resolve, reject),
            };
          },
        };
      },
    };
  },
  async transaction(callback) {
    return callback(executor);
  },
};

beforeEach(() => {
  resetState();
  process.env.AUTH_OIDC_AUTO_PROVISION = "true";
  process.env.AUTH_OIDC_AUTO_PROVISION_ORG_ID = ORG_ID;
  process.env.AUTH_OIDC_AUTO_PROVISION_ROLE = "viewer";
  delete process.env.AUTH_OIDC_AUTO_PROVISION_ORG_SLUG;
  delete process.env.AUTH_OIDC_AUTO_PROVISION_GROUP_CLAIM;
});

afterEach(() => {
  delete process.env.AUTH_OIDC_AUTO_PROVISION;
  delete process.env.AUTH_OIDC_AUTO_PROVISION_ORG_ID;
  delete process.env.AUTH_OIDC_AUTO_PROVISION_ORG_SLUG;
  delete process.env.AUTH_OIDC_AUTO_PROVISION_ROLE;
  delete process.env.AUTH_OIDC_AUTO_PROVISION_GROUP_CLAIM;
});

mock.module("../lib/db.ts", { namedExports: { db: executor } });
mock.module("../db/schema.ts", {
  namedExports: {
    users,
    organizations,
    accessRoles,
    organizationMemberships,
  },
});
mock.module("drizzle-orm", { namedExports: { and, eq } });
mock.module("bcryptjs", {
  namedExports: { hash: async (value) => `$hashed$${value}` },
});

const {
  displayNameFromExternalProfile,
  resolveOidcAutoProvisionedUser,
} = await import("../lib/oidc-provision.ts");

test("auto-provision off leaves missing users unauthorized", async () => {
  process.env.AUTH_OIDC_AUTO_PROVISION = "false";
  assert.equal(
    await resolveOidcAutoProvisionedUser({
      email: "new@example.com",
      emailVerified: true,
      name: "New",
    }),
    null,
  );
  assert.equal(state.users.length, 0);
});

test("verified email creates user and membership when enabled", async () => {
  const user = await resolveOidcAutoProvisionedUser({
    email: "New@Example.com",
    emailVerified: true,
    name: "New User",
  });
  assert.equal(user.email, "new@example.com");
  assert.equal(user.name, "New User");
  assert.equal(user.isActive, true);
  assert.equal(state.memberships.length, 1);
  assert.equal(state.memberships[0].organizationId, ORG_ID);
  assert.equal(state.memberships[0].roleKey, "viewer");
  assert.match(user.passwordHash, /^\$hashed\$/);
});

test("unverified email never creates a user", async () => {
  assert.equal(
    await resolveOidcAutoProvisionedUser({
      email: "new@example.com",
      emailVerified: false,
      name: "New",
    }),
    null,
  );
  assert.equal(
    await resolveOidcAutoProvisionedUser({
      email: "new@example.com",
      emailVerified: /** @type {any} */ ("true"),
      name: "New",
    }),
    null,
  );
  assert.equal(state.users.length, 0);
});

test("inactive users are not reactivated", async () => {
  state.users.push({
    id: USER_ID,
    email: "old@example.com",
    name: "Old",
    isActive: false,
    passwordHash: "x",
  });
  assert.equal(
    await resolveOidcAutoProvisionedUser({
      email: "old@example.com",
      emailVerified: true,
    }),
    null,
  );
  assert.equal(state.users[0].isActive, false);
  assert.equal(state.memberships.length, 0);
});

test("missing org or role fails closed for new users", async () => {
  state.organizations = [];
  assert.equal(
    await resolveOidcAutoProvisionedUser({
      email: "new@example.com",
      emailVerified: true,
    }),
    null,
  );
  assert.equal(state.users.length, 0);

  resetState();
  process.env.AUTH_OIDC_AUTO_PROVISION = "true";
  process.env.AUTH_OIDC_AUTO_PROVISION_ORG_ID = ORG_ID;
  process.env.AUTH_OIDC_AUTO_PROVISION_ROLE = "missing-role";
  state.roles = [];
  assert.equal(
    await resolveOidcAutoProvisionedUser({
      email: "new@example.com",
      emailVerified: true,
    }),
    null,
  );
  assert.equal(state.users.length, 0);
});

test("fixed ROLE leaves existing membership role unchanged", async () => {
  state.users.push({
    id: USER_ID,
    email: "member@example.com",
    name: "Member",
    isActive: true,
    passwordHash: "x",
    role: "viewer",
  });
  state.memberships.push({
    organizationId: ORG_ID,
    userId: USER_ID,
    roleKey: "viewer",
  });
  process.env.AUTH_OIDC_AUTO_PROVISION_ROLE = "admin";
  state.roles.push({ organizationId: ORG_ID, key: "admin" });

  const user = await resolveOidcAutoProvisionedUser({
    email: "member@example.com",
    emailVerified: true,
  });
  assert.equal(user.id, USER_ID);
  assert.equal(state.memberships.length, 1);
  assert.equal(state.memberships[0].roleKey, "viewer");
  assert.equal(state.users[0].role, "viewer");
});

test("group map upgrades existing membership role on later login", async () => {
  state.roles = [
    { organizationId: ORG_ID, key: "admin" },
    { organizationId: ORG_ID, key: "editor" },
    { organizationId: ORG_ID, key: "viewer" },
  ];
  process.env.AUTH_OIDC_AUTO_PROVISION_ROLE =
    "admin:inventory-admins,editor:inventory-editors,viewer";
  state.users.push({
    id: USER_ID,
    email: "member@example.com",
    name: "Member",
    isActive: true,
    passwordHash: "x",
    role: "viewer",
  });
  state.memberships.push({
    organizationId: ORG_ID,
    userId: USER_ID,
    roleKey: "viewer",
  });

  const user = await resolveOidcAutoProvisionedUser({
    email: "member@example.com",
    emailVerified: true,
    groups: ["inventory-admins"],
  });
  assert.equal(user.id, USER_ID);
  assert.equal(user.role, "admin");
  assert.equal(state.memberships[0].roleKey, "admin");
  assert.equal(state.users[0].role, "admin");
});

test("group map downgrades existing membership role on later login", async () => {
  state.roles = [
    { organizationId: ORG_ID, key: "admin" },
    { organizationId: ORG_ID, key: "editor" },
    { organizationId: ORG_ID, key: "viewer" },
  ];
  process.env.AUTH_OIDC_AUTO_PROVISION_ROLE =
    "admin:inventory-admins,editor:inventory-editors,viewer";
  state.users.push({
    id: USER_ID,
    email: "member@example.com",
    name: "Member",
    isActive: true,
    passwordHash: "x",
    role: "admin",
  });
  state.memberships.push({
    organizationId: ORG_ID,
    userId: USER_ID,
    roleKey: "admin",
  });

  const user = await resolveOidcAutoProvisionedUser({
    email: "member@example.com",
    emailVerified: true,
    groups: ["inventory-editors"],
  });
  assert.equal(user.role, "editor");
  assert.equal(state.memberships[0].roleKey, "editor");
  assert.equal(state.users[0].role, "editor");
});

test("group map with no match leaves existing membership role unchanged", async () => {
  state.roles = [
    { organizationId: ORG_ID, key: "admin" },
    { organizationId: ORG_ID, key: "editor" },
  ];
  process.env.AUTH_OIDC_AUTO_PROVISION_ROLE =
    "admin:inventory-admins,editor:inventory-editors";
  state.users.push({
    id: USER_ID,
    email: "member@example.com",
    name: "Member",
    isActive: true,
    passwordHash: "x",
    role: "editor",
  });
  state.memberships.push({
    organizationId: ORG_ID,
    userId: USER_ID,
    roleKey: "editor",
  });

  const user = await resolveOidcAutoProvisionedUser({
    email: "member@example.com",
    emailVerified: true,
    groups: ["unrelated"],
  });
  assert.equal(user.id, USER_ID);
  assert.equal(state.memberships[0].roleKey, "editor");
  assert.equal(state.users[0].role, "editor");
});

test("group map missing org role key leaves existing role and does not crash", async () => {
  state.roles = [
    { organizationId: ORG_ID, key: "viewer" },
    { organizationId: ORG_ID, key: "editor" },
  ];
  process.env.AUTH_OIDC_AUTO_PROVISION_ROLE =
    "admin:inventory-admins,editor:inventory-editors,viewer";
  state.users.push({
    id: USER_ID,
    email: "member@example.com",
    name: "Member",
    isActive: true,
    passwordHash: "x",
    role: "viewer",
  });
  state.memberships.push({
    organizationId: ORG_ID,
    userId: USER_ID,
    roleKey: "viewer",
  });

  const user = await resolveOidcAutoProvisionedUser({
    email: "member@example.com",
    emailVerified: true,
    groups: ["inventory-admins"],
  });
  assert.equal(user.id, USER_ID);
  assert.equal(state.memberships[0].roleKey, "viewer");
  assert.equal(state.users[0].role, "viewer");
});

test("IdP group map picks highest matching role", async () => {
  state.roles = [
    { organizationId: ORG_ID, key: "admin" },
    { organizationId: ORG_ID, key: "editor" },
    { organizationId: ORG_ID, key: "viewer" },
  ];
  process.env.AUTH_OIDC_AUTO_PROVISION_ROLE =
    "admin:inventory-admins,editor:inventory-editors,viewer";

  const adminUser = await resolveOidcAutoProvisionedUser({
    email: "boss@example.com",
    emailVerified: true,
    groups: ["inventory-editors", "inventory-admins"],
  });
  assert.equal(adminUser.role, "admin");
  assert.equal(state.memberships[0].roleKey, "admin");

  resetState();
  state.roles = [
    { organizationId: ORG_ID, key: "admin" },
    { organizationId: ORG_ID, key: "editor" },
    { organizationId: ORG_ID, key: "viewer" },
  ];
  process.env.AUTH_OIDC_AUTO_PROVISION = "true";
  process.env.AUTH_OIDC_AUTO_PROVISION_ORG_ID = ORG_ID;
  process.env.AUTH_OIDC_AUTO_PROVISION_ROLE =
    "admin:inventory-admins,editor:inventory-editors,viewer";

  const editorUser = await resolveOidcAutoProvisionedUser({
    email: "edit@example.com",
    emailVerified: true,
    groups: ["inventory-editors"],
  });
  assert.equal(editorUser.role, "editor");
  assert.equal(state.memberships[0].roleKey, "editor");
});

test("group map without match and without fallback refuses new users", async () => {
  state.roles = [
    { organizationId: ORG_ID, key: "admin" },
    { organizationId: ORG_ID, key: "editor" },
  ];
  process.env.AUTH_OIDC_AUTO_PROVISION_ROLE =
    "admin:inventory-admins,editor:inventory-editors";

  assert.equal(
    await resolveOidcAutoProvisionedUser({
      email: "nobody@example.com",
      emailVerified: true,
      groups: ["unrelated"],
    }),
    null,
  );
  assert.equal(state.users.length, 0);
});

test("display name falls back to email local-part", () => {
  assert.equal(
    displayNameFromExternalProfile({ email: "ada@example.com" }),
    "ada",
  );
  assert.equal(
    displayNameFromExternalProfile({
      email: "ada@example.com",
      profile: { preferred_username: "Ada Lovelace" },
      nameClaim: "preferred_username",
    }),
    "Ada Lovelace",
  );
});
