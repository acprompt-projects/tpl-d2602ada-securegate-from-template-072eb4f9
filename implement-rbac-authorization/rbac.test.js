const { RBAC, rbacMiddleware, requirePermission, DEFAULT_ROLE_HIERARCHY } = require('./rbac');

const rolePermissions = {
  superadmin: ['*'],
  admin:      ['users:read', 'users:write', 'users:delete', 'metrics:read', 'alerts:read', 'alerts:write'],
  editor:     ['metrics:read', 'metrics:write', 'alerts:read'],
  viewer:     ['metrics:read', 'alerts:read'],
  service:    ['metrics:ingest', 'alerts:send'],
  anonymous:  [],
};

let passed = 0;
let failed = 0;
function assert(cond, msg) { if (cond) { passed++; } else { failed++; console.error(`FAIL: ${msg}`); } }

// --- Role chain resolution ---
const rbac = new RBAC();
const adminChain = rbac.resolveRoleChain('admin');
assert(adminChain.includes('admin') && adminChain.includes('editor') && adminChain.includes('viewer'),
  'admin inherits editor and viewer');

const viewerChain = rbac.resolveRoleChain('viewer');
assert(viewerChain.length === 2 && viewerChain[0] === 'viewer' && viewerChain[1] === 'anonymous',
  'viewer inherits anonymous');

const superChain = rbac.resolveRoleChain('superadmin');
assert(superChain.length === 5, 'superadmin chain has all 5 roles');

// --- Effective permissions ---
const viewerPerms = rbac.getEffectivePermissions('viewer', rolePermissions);
assert(viewerPerms.has('metrics:read') && viewerPerms.has('alerts:read'), 'viewer has read perms');
assert(!viewerPerms.has('metrics:write'), 'viewer lacks write perms');

const editorPerms = rbac.getEffectivePermissions('editor', rolePermissions);
assert(editorPerms.has('metrics:write') && editorPerms.has('alerts:read'), 'editor inherits viewer + own');
assert(!editorPerms.has('users:read'), 'editor cannot access admin perms');

const adminPerms = rbac.getEffectivePermissions('admin', rolePermissions);
assert(adminPerms.has('users:delete') && adminPerms.has('metrics:read') && adminPerms.has('alerts:read'),
  'admin inherits all below');

const saPerms = rbac.getEffectivePermissions('superadmin', rolePermissions);
assert(saPerms.has('*'), 'superadmin has wildcard');

const anonPerms = rbac.getEffectivePermissions('anonymous', rolePermissions);
assert(anonPerms.size === 0, 'anonymous has no perms');

// --- Policy checks ---
rbac.registerPolicy('users', (action, ctx) => {
  if (action === 'delete' && ctx.user?.id === ctx.params?.targetId) return false;
  return true;
});
const p1 = rbac.checkPolicy('users', 'delete', { user: { id: 'u1' }, params: { targetId: 'u2' } });
assert(p1.allowed, 'policy allows delete of other user');

const p2 = rbac.checkPolicy('users', 'delete', { user: { id: 'u1' }, params: { targetId: 'u1' } });
assert(!p2.allowed, 'policy denies self-delete');

rbac.registerPolicy('metrics', { 'read': true, 'write': true, 'ingest': true });
const p3 = rbac.checkPolicy('metrics', 'read', {});
assert(p3.allowed, 'static policy allows read');
const p4 = rbac.checkPolicy('metrics', 'admin', {});
assert(!p4.allowed, 'static policy denies unspecified action');

const p5 = rbac.checkPolicy('unknown-resource', 'read', {});
assert(p5.allowed && p5.reason === 'no-policy', 'no policy defaults to allow');

// --- Middleware ---
function mockRes() {
  const r = { statusCode: null, body: null, status(c) { r.statusCode = c; return r; }, json(d) { r.body = d; return r; } };
  return r;
}

// allowed request
const req1 = { user: { role: 'editor' }, requiredPermission: 'metrics:read' };
const res1 = mockRes();
let nextCalled = false;
rbacMiddleware(rbac, rolePermissions)(req1, res1, () => { nextCalled = true; });
assert(nextCalled && req1.rbac.role === 'editor', 'middleware calls next for allowed');
assert(req1.rbac.permissions.has('metrics:read'), 'middleware sets rbac on req');

// denied request
const req2 = { user: { role: 'viewer' }, requiredPermission: 'users:delete' };
const res2 = mockRes();
rbacMiddleware(rbac, rolePermissions)(req2, res2, () => {});
assert(res2.statusCode === 403, 'middleware returns 403 for denied');

// unknown role
const req3 = { user: { role: 'hacker' }, requiredPermission: 'metrics:read' };
const res3 = mockRes();
rbacMiddleware(rbac, rolePermissions)(req3, res3, () => {});
assert(res3.statusCode === 403 && res3.body.error === 'forbidden', 'middleware rejects unknown role');

// wildcard superadmin
const req4 = { user: { role: 'superadmin' }, requiredPermission: 'anything:here' };
const res4 = mockRes();
let next4 = false;
rbacMiddleware(rbac, rolePermissions)(req4, res4, () => { next4 = true; });
assert(next4, 'superadmin wildcard passes any permission');

// requirePermission helper
const req5 = {};
const res5 = mockRes();
requirePermission('alerts:write', 'alerts')(req5, res5, () => {});
assert(req5.requiredPermission === 'alerts:write' && req5.resource === 'alerts', 'requirePermission sets req fields');

// policy-based middleware
rbac.registerPolicy('alerts', (action, ctx) => ctx.user?.role !== 'anonymous');
const req6 = { user: { role: 'viewer' }, requiredPermission: 'alerts:read', resource: 'alerts' };
const res6 = mockRes();
let next6 = false;
rbacMiddleware(rbac, rolePermissions)(req6, res6, () => { next6 = true; });
assert(next6, 'policy allows non-anonymous for alerts');

const req7 = { user: { role: 'anonymous' }, requiredPermission: 'alerts:read', resource: 'alerts' };
const res7 = mockRes();
rbacMiddleware(rbac, rolePermissions)(req7, res7, () => {});
assert(res7.statusCode === 403, 'policy denies anonymous for alerts');

// custom role field
const req8 = { user: { userRole: 'admin' }, requiredPermission: 'users:read' };
const res8 = mockRes();
let next8 = false;
rbacMiddleware(rbac, rolePermissions, { roleField: 'userRole' })(req8, res8, () => { next8 = true; });
assert(next8, 'custom roleField works');

console.log(`\nResults: ${passed} passed, ${failed} failed out of ${passed + failed}`);
process.exit(failed > 0 ? 1 : 0);