// Copyright 2023-2026 Ant Investor Ltd
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

import 'package:antinvestor_ui_core/antinvestor_ui_core.dart';

/// A role the partition defines.
class PartitionRoleInfo {
  const PartitionRoleInfo({required this.name});

  final String name;
}

/// A person or service account bound to roles.
class PartitionPrincipalInfo {
  const PartitionPrincipalInfo({
    required this.id,
    required this.label,
    this.kind = 'user',
    this.roles = const [],
  });

  final String id;
  final String label;

  /// `user` or `service_account`.
  final String kind;
  final List<String> roles;
}

/// An OAuth client that signs in to this partition.
class PartitionClientInfo {
  const PartitionClientInfo({
    required this.id,
    this.redirectUris = const [],
    this.postLogoutUris = const [],
  });

  final String id;
  final List<String> redirectUris;
  final List<String> postLogoutUris;
}

/// Roles and the people/service accounts bound to them.
abstract class PartitionAccessStore {
  Future<List<PartitionRoleInfo>> roles(PartitionConfigContext context);

  Future<void> createRole(PartitionConfigContext context, String name);

  Future<List<PartitionPrincipalInfo>> principals(
    PartitionConfigContext context,
  );

  Future<void> assignRole(
    PartitionConfigContext context,
    String principalId,
    String role,
  );

  Future<String?> defaultRole(PartitionConfigContext context);

  Future<void> setDefaultRole(PartitionConfigContext context, String role);
}

/// The partition's OAuth clients.
abstract class PartitionClientStore {
  Future<List<PartitionClientInfo>> clients(PartitionConfigContext context);

  Future<void> setRedirectUris(
    PartitionConfigContext context,
    String clientId,
    List<String> redirectUris,
    List<String> postLogoutUris,
  );
}

/// Ensures a partition can be administered and signed in to: the role set,
/// an owner, the default role and the redirect URIs of its product clients.
///
/// Required roles and client URIs are constructor values (plain Dart), so a
/// host states its own product's expectations.
class PartitionAccessStep extends PartitionConfigStep {
  PartitionAccessStep({
    required this.access,
    required this.clients,
    this.requiredRoles = const ['owner', 'admin', 'member'],
    this.requiredClients = const {},
    this.defaultRole = 'member',
  });

  final PartitionAccessStore access;
  final PartitionClientStore clients;
  final List<String> requiredRoles;

  /// client id -> the redirect URIs it must allow.
  final Map<String, List<String>> requiredClients;
  final String defaultRole;

  /// The last plan input: apply never carries secrets or ids in a plan, so it
  /// reads the operator's values from the plan call that preceded it.
  PartitionConfigInput _lastInput = const PartitionConfigInput();

  @override
  String get id => 'access.partition';

  @override
  String get title => 'Access and sign-in';

  @override
  String get description =>
      'Roles, an owner, the default role and the sign-in redirects of this partition.';

  @override
  Set<String> get permissions => const {'partition_manage'};

  @override
  List<String> get auditEvents => const [
    'access.role_assigned',
    'client.redirects_changed',
    'partition.default_role_changed',
  ];

  Future<_Resolved> _resolve(PartitionConfigContext context) async {
    final roles = await access.roles(context);
    final principals = await access.principals(context);
    final role = await access.defaultRole(context);
    final clients = await this.clients.clients(context);
    return _Resolved(
      roles: roles.map((r) => r.name).toSet(),
      principals: principals,
      defaultRole: role,
      clients: clients,
    );
  }

  @override
  Future<PartitionConfigCheck> check(PartitionConfigContext context) async {
    final res = await _resolve(context);
    return PartitionConfigCheck(findings: _findings(res));
  }

  List<PartitionConfigFinding> _findings(_Resolved res) {
    final findings = <PartitionConfigFinding>[];
    for (final role in requiredRoles) {
      findings.add(
        PartitionConfigFinding(
          resource: 'role:$role',
          status: res.roles.contains(role)
              ? PartitionConfigStatus.ok
              : PartitionConfigStatus.missing,
        ),
      );
    }
    final hasOwner = res.principals.any((p) => p.roles.contains('owner'));
    findings.add(
      PartitionConfigFinding(
        resource: 'owner',
        status: hasOwner
            ? PartitionConfigStatus.ok
            : PartitionConfigStatus.missing,
        detail: hasOwner ? '' : 'no principal holds the owner role',
      ),
    );
    findings.add(
      PartitionConfigFinding(
        resource: 'default_role',
        status: res.defaultRole == null
            ? PartitionConfigStatus.missing
            : res.defaultRole == defaultRole
            ? PartitionConfigStatus.ok
            : PartitionConfigStatus.drift,
        detail: res.defaultRole ?? 'not set',
      ),
    );
    for (final entry in requiredClients.entries) {
      final client = res.clients.where((c) => c.id == entry.key).firstOrNull;
      if (client == null) {
        findings.add(
          PartitionConfigFinding(
            resource: 'client:${entry.key}',
            status: PartitionConfigStatus.missing,
            detail: 'client not found',
          ),
        );
        continue;
      }
      for (final uri in entry.value) {
        findings.add(
          PartitionConfigFinding(
            resource: 'client:${entry.key}:$uri',
            status: client.redirectUris.contains(uri)
                ? PartitionConfigStatus.ok
                : PartitionConfigStatus.missing,
          ),
        );
      }
    }
    return findings;
  }

  @override
  Future<PartitionConfigPlan> plan(
    PartitionConfigContext context,
    PartitionConfigInput input,
  ) async {
    _lastInput = input;
    final res = await _resolve(context);
    final ownerId = input.value<String>('owner_principal_id') ?? '';
    final items = <PartitionConfigPlanItem>[];
    for (final role in requiredRoles) {
      if (!res.roles.contains(role)) {
        items.add(
          PartitionConfigPlanItem(action: 'create', resource: 'role:$role'),
        );
      }
    }
    if (res.defaultRole != defaultRole) {
      items.add(
        PartitionConfigPlanItem(
          action: res.defaultRole == null ? 'create' : 'update',
          resource: 'default_role',
          detail: defaultRole,
        ),
      );
    }
    if (!res.principals.any((p) => p.roles.contains('owner'))) {
      items.add(
        PartitionConfigPlanItem(
          action: ownerId.isEmpty ? 'needs-input' : 'update',
          resource: 'owner',
          detail: ownerId.isEmpty ? 'choose the owner' : ownerId,
        ),
      );
    }
    for (final entry in requiredClients.entries) {
      final client = res.clients.where((c) => c.id == entry.key).firstOrNull;
      if (client == null) {
        items.add(
          PartitionConfigPlanItem(
            action: 'needs-input',
            resource: 'client:${entry.key}',
            detail: 'create the OAuth client first',
          ),
        );
        continue;
      }
      final missing = entry.value
          .where((u) => !client.redirectUris.contains(u))
          .toList();
      if (missing.isNotEmpty) {
        items.add(
          PartitionConfigPlanItem(
            action: 'update',
            resource: 'client:${entry.key}',
            detail: missing.join(', '),
          ),
        );
      }
    }
    return PartitionConfigPlan(items: items);
  }

  @override
  Future<PartitionConfigResult> apply(
    PartitionConfigContext context,
    PartitionConfigPlan plan,
  ) async {
    final res = await _resolve(context);
    final applied = <String>[];
    final failed = <PartitionConfigFailure>[];
    Future<void> attempt(String resource, Future<void> Function() run) async {
      try {
        await run();
        applied.add(resource);
      } catch (e) {
        failed.add(
          PartitionConfigFailure(resource: resource, message: e.toString()),
        );
      }
    }

    for (final role in requiredRoles) {
      if (!res.roles.contains(role)) {
        await attempt('role:$role', () => access.createRole(context, role));
      }
    }
    if (res.defaultRole != defaultRole) {
      await attempt(
        'default_role',
        () => access.setDefaultRole(context, defaultRole),
      );
    }
    final ownerId = _lastInput.value<String>('owner_principal_id') ?? '';
    if (ownerId.isNotEmpty &&
        !res.principals.any((p) => p.roles.contains('owner'))) {
      await attempt(
        'owner',
        () => access.assignRole(context, ownerId, 'owner'),
      );
    }
    for (final entry in requiredClients.entries) {
      final client = res.clients.where((c) => c.id == entry.key).firstOrNull;
      if (client == null) continue;
      final missing = entry.value
          .where((u) => !client.redirectUris.contains(u))
          .toList();
      if (missing.isEmpty) continue;
      await attempt(
        'client:${entry.key}',
        () => clients.setRedirectUris(context, entry.key, [
          ...client.redirectUris,
          ...missing,
        ], client.postLogoutUris),
      );
    }
    return PartitionConfigResult(applied: applied, failed: failed);
  }

  @override
  Future<PartitionConfigVerification> verify(
    PartitionConfigContext context,
  ) async {
    final res = await _resolve(context);
    final checks = _findings(res);
    return PartitionConfigVerification(
      passed: checks.every((c) => c.status == PartitionConfigStatus.ok),
      checks: checks,
    );
  }
}

class _Resolved {
  const _Resolved({
    required this.roles,
    required this.principals,
    required this.defaultRole,
    required this.clients,
  });

  final Set<String> roles;
  final List<PartitionPrincipalInfo> principals;
  final String? defaultRole;
  final List<PartitionClientInfo> clients;
}

extension _FirstOrNull<T> on Iterable<T> {
  T? get firstOrNull => isEmpty ? null : first;
}
