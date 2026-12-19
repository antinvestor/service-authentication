-- Copyright 2023-2026 Ant Investor Ltd
-- Payment: the member role no longer holds route_view (2026-12-19).
--
-- service-payment #473 (admin routes choose a declared destination) took
-- route_view off ROLE_MEMBER: payment routes are partition staff
-- configuration, and the production OPL already grants route_view only to
-- owner, admin, operator, viewer and service. v0.18.5 is the first release
-- whose generated descriptor carries the change, and its setup Job got 409:
-- registration keeps role bindings additive-only and refused the removal of
-- service_payment.member.route_view. The stored binding is narrowed here to
-- match; member keeps payment_search and payment_status_view, so no binding
-- is left empty. The generation bump makes the next registration reconcile.
-- The guard keeps a re-run a no-op.

UPDATE service_namespaces
SET role_bindings = jsonb_set(role_bindings, '{member}', (role_bindings -> 'member') - 'route_view'),
    generation = generation + 1,
    modified_at = CURRENT_TIMESTAMP
WHERE namespace = 'service_payment'
  AND role_bindings -> 'member' ? 'route_view';
