import 'package:flutter_test/flutter_test.dart';

import 'package:antinvestor_ui_core/antinvestor_ui_core.dart';
import 'package:antinvestor_ui_tenancy/antinvestor_ui_tenancy.dart';

class FakeAccess implements PartitionAccessStore {
  final roleNames = <String>{'owner', 'admin', 'member'};
  final people = <PartitionPrincipalInfo>[];
  String? currentDefaultRole;
  final created = <String>[];
  final assigned = <String>[];

  @override
  Future<List<PartitionRoleInfo>> roles(PartitionConfigContext context) async =>
      [for (final r in roleNames) PartitionRoleInfo(name: r)];

  @override
  Future<void> createRole(PartitionConfigContext context, String name) async {
    created.add(name);
    roleNames.add(name);
  }

  @override
  Future<List<PartitionPrincipalInfo>> principals(
    PartitionConfigContext context,
  ) async => people;

  @override
  Future<void> assignRole(
    PartitionConfigContext context,
    String principalId,
    String role,
  ) async {
    assigned.add('$principalId:$role');
    final i = people.indexWhere((p) => p.id == principalId);
    if (i >= 0) {
      people[i] = PartitionPrincipalInfo(
        id: principalId,
        label: people[i].label,
        roles: [...people[i].roles, role],
      );
    } else {
      people.add(
        PartitionPrincipalInfo(
          id: principalId,
          label: principalId,
          roles: [role],
        ),
      );
    }
  }

  @override
  Future<String?> defaultRole(PartitionConfigContext context) async =>
      currentDefaultRole;

  @override
  Future<void> setDefaultRole(
    PartitionConfigContext context,
    String role,
  ) async {
    currentDefaultRole = role;
  }
}

class FakeClients implements PartitionClientStore {
  final list = <PartitionClientInfo>[];
  bool fail = false;

  @override
  Future<List<PartitionClientInfo>> clients(
    PartitionConfigContext context,
  ) async => list;

  @override
  Future<void> setRedirectUris(
    PartitionConfigContext context,
    String clientId,
    List<String> redirectUris,
    List<String> postLogoutUris,
  ) async {
    if (fail) throw StateError('client unavailable');
    final i = list.indexWhere((c) => c.id == clientId);
    list[i] = PartitionClientInfo(
      id: clientId,
      redirectUris: redirectUris,
      postLogoutUris: postLogoutUris,
    );
  }
}

const ctx = PartitionConfigContext(tenantId: 't1', partitionId: 'p1');
const callback = 'https://stawicv.com/auth/callback';

void main() {
  late FakeAccess access;
  late FakeClients clients;

  setUp(() {
    access = FakeAccess();
    clients = FakeClients();
  });

  PartitionAccessStep step() => PartitionAccessStep(
    access: access,
    clients: clients,
    requiredClients: const {
      'cv-spa': [callback],
    },
  );

  test(
    'check reports the missing default role, owner and client URI',
    () async {
      clients.list.add(const PartitionClientInfo(id: 'cv-spa'));
      final check = await step().check(ctx);

      expect(
        check.findings.singleWhere((f) => f.resource == 'default_role').status,
        PartitionConfigStatus.missing,
      );
      expect(
        check.findings.singleWhere((f) => f.resource == 'owner').status,
        PartitionConfigStatus.missing,
      );
      expect(
        check.findings
            .singleWhere((f) => f.resource == 'client:cv-spa:$callback')
            .status,
        PartitionConfigStatus.missing,
      );
      expect(check.ok, isFalse);
    },
  );

  test('apply sets the default role, owner and client redirects', () async {
    clients.list.add(const PartitionClientInfo(id: 'cv-spa'));
    final s = step();
    final input = const PartitionConfigInput(
      values: {'owner_principal_id': 'u1'},
    );
    final result = await s.apply(ctx, await s.plan(ctx, input));

    expect(result.failed, isEmpty);
    expect(access.currentDefaultRole, 'member');
    expect(access.assigned, contains('u1:owner'));
    expect(clients.list.single.redirectUris, contains(callback));
    final after = await s.check(ctx);
    expect(
      after.findings.where((f) => f.status != PartitionConfigStatus.ok),
      isEmpty,
    );
  });

  test('a missing required role is created', () async {
    access.roleNames.remove('admin');
    final s = step();
    await s.apply(ctx, await s.plan(ctx, const PartitionConfigInput()));
    expect(access.created, contains('admin'));
  });

  test('a client failure is reported without stopping earlier steps', () async {
    clients.fail = true;
    clients.list.add(const PartitionClientInfo(id: 'cv-spa'));
    final s = step();
    final result = await s.apply(
      ctx,
      await s.plan(
        ctx,
        const PartitionConfigInput(values: {'owner_principal_id': 'u1'}),
      ),
    );

    expect(result.failed, isNotEmpty);
    expect(
      access.currentDefaultRole,
      'member',
      reason: 'default role applied first',
    );
  });

  test('verify passes only when everything is set', () async {
    expect((await step().verify(ctx)).passed, isFalse);

    clients.list.add(const PartitionClientInfo(id: 'cv-spa'));
    final s = step();
    await s.apply(
      ctx,
      await s.plan(
        ctx,
        const PartitionConfigInput(values: {'owner_principal_id': 'u1'}),
      ),
    );
    expect((await s.verify(ctx)).passed, isTrue);
  });
}
