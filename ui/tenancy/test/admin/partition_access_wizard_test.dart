import 'package:material_ui/material_ui.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:antinvestor_ui_core/antinvestor_ui_core.dart';
import 'package:antinvestor_ui_tenancy/antinvestor_ui_tenancy.dart';

import 'partition_access_step_test.dart'
    show FakeAccess, FakeClients, callback, ctx;

void main() {
  testWidgets('the wizard configures access end to end', (tester) async {
    final access = FakeAccess();
    final clients = FakeClients()
      ..list.add(const PartitionClientInfo(id: 'cv-spa'));
    final step = PartitionAccessStep(
      access: access,
      clients: clients,
      requiredClients: const {
        'cv-spa': [callback],
      },
    );

    await tester.pumpWidget(
      ProviderScope(
        overrides: [
          userPermissionsProvider.overrideWith(
            (ref) async => {'partition_manage'},
          ),
        ],
        child: MaterialApp(
          home: Scaffold(
            body: PartitionConfigWizard(
              context: ctx,
              steps: [step],
              input: const PartitionConfigInput(
                values: {'owner_principal_id': 'u1'},
              ),
            ),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();

    expect(find.text('Access and sign-in'), findsOneWidget);
    expect(find.text('Missing'), findsWidgets);

    final apply = find.byKey(
      const ValueKey('admin-action-access.partition_apply'),
    );
    await tester.ensureVisible(apply);
    await tester.tap(apply);
    await tester.pumpAndSettle();

    expect(access.assigned, contains('u1:owner'));
    expect(clients.list.single.redirectUris, contains(callback));
    expect(find.text('OK'), findsWidgets);
  });
}
