const DEFAULT_ROLE_HIERARCHY = {
  superadmin: { rank: 100, inherits: ['admin'] },
  admin:      { rank: 80,  inherits: ['editor'] },
  editor:     { rank: 60,  inherits: ['viewer'] },
  viewer:     { rank: 40,  inherits: [] },
  service:    { rank: 20,  inherits: [] },
  anonymous:  { rank: 0,   inherits: [] },
};

class RBAC {
  constructor(roleHierarchy = DEFAULT_ROLE_HIERARCHY) {
    this.hierarchy = roleHierarchy;
    this._resolvedParents = new Map();
    this._policies = new Map();
  }

  resolveRoleChain(role) {
    if (this._resolvedParents.has(role)) return this._resolvedParents.get(role);
    const visited = new Set();
    const chain = [];
    const walk = (r) => {
      if (visited.has(r) || !this.hierarchy[r]) return;
      visited.add(r);
      chain.push(r);
      const inherited = this.hierarchy[r].inherits || [];
      for (const parent of inherited) walk(parent);
    };
    walk(role);
    this._resolvedParents.set(role, chain);
    return chain;
  }

  getEffectivePermissions(role, rolePermissions) {
    const chain = this.resolveRoleChain(role);
    const effective = new Set();
    for (const r of chain) {
      const perms = rolePermissions[r] || [];
      for (const p of perms) effective.add(p);
    }
    return effective;
  }

  registerPolicy(resource, policy) {
    this._policies.set(resource, policy);
  }

  checkPolicy(resource, action, context) {
    const policy = this._policies.get(resource);
    if (!policy) return { allowed: true, reason: 'no-policy' };
    if (typeof policy === 'function') {
      const result = policy(action, context);
      return { allowed: !!result, reason: result ? 'policy-passed' : 'policy-denied' };
    }
    const allowed = policy[action] || policy['*'] || false;
    return { allowed: !!allowed, reason: allowed ? 'policy-passed' : 'policy-denied' };
  }
}

function rbacMiddleware(rbacInstance, rolePermissions, options = {}) {
  const { roleField = 'role', contextBuilder } = options;

  return (req, res, next) => {
    const userRole = req.user?.[roleField] || 'anonymous';
    const requiredPermission = req.requiredPermission || null;
    const resource = req.resource || null;

    if (!rbacInstance.hierarchy[userRole]) {
      return res.status(403).json({ error: 'forbidden', message: `Unknown role: ${userRole}` });
    }

    const effectivePerms = rbacInstance.getEffectivePermissions(userRole, rolePermissions);

    if (resource) {
      const ctx = contextBuilder ? contextBuilder(req) : { user: req.user, params: req.params };
      const policyResult = rbacInstance.checkPolicy(resource, requiredPermission, ctx);
      if (!policyResult.allowed) {
        return res.status(403).json({ error: 'forbidden', message: policyResult.reason });
      }
    }

    if (requiredPermission && !effectivePerms.has(requiredPermission)) {
      return res.status(403).json({ error: 'forbidden', message: `Missing permission: ${requiredPermission}` });
    }

    req.rbac = { role: userRole, permissions: effectivePerms };
    next();
  };
}

function requirePermission(permission, resource) {
  return (req, res, next) => {
    req.requiredPermission = permission;
    req.resource = resource || null;
    next();
  };
}

module.exports = { RBAC, rbacMiddleware, requirePermission, DEFAULT_ROLE_HIERARCHY };