// This is a generated file - do not edit.
//
// Generated from tenancy/v1/tenancy.proto.

// @dart = 3.3

// ignore_for_file: annotate_overrides, camel_case_types, comment_references
// ignore_for_file: constant_identifier_names
// ignore_for_file: curly_braces_in_flow_control_structures
// ignore_for_file: deprecated_member_use_from_same_package, library_prefixes
// ignore_for_file: non_constant_identifier_names, prefer_relative_imports

import 'dart:async' as $async;
import 'dart:core' as $core;

import 'package:protobuf/protobuf.dart' as $pb;

import 'tenancy.pb.dart' as $4;
import 'tenancy.pbjson.dart';

export 'tenancy.pb.dart';

abstract class TenancyServiceBase extends $pb.GeneratedService {
  $async.Future<$4.GetTenantResponse> getTenant(
      $pb.ServerContext ctx, $4.GetTenantRequest request);
  $async.Future<$4.ListTenantResponse> listTenant(
      $pb.ServerContext ctx, $4.ListTenantRequest request);
  $async.Future<$4.CreateTenantResponse> createTenant(
      $pb.ServerContext ctx, $4.CreateTenantRequest request);
  $async.Future<$4.UpdateTenantResponse> updateTenant(
      $pb.ServerContext ctx, $4.UpdateTenantRequest request);
  $async.Future<$4.RemoveTenantResponse> removeTenant(
      $pb.ServerContext ctx, $4.RemoveTenantRequest request);
  $async.Future<$4.ListPartitionResponse> listPartition(
      $pb.ServerContext ctx, $4.ListPartitionRequest request);
  $async.Future<$4.CreatePartitionResponse> createPartition(
      $pb.ServerContext ctx, $4.CreatePartitionRequest request);
  $async.Future<$4.GetPartitionResponse> getPartition(
      $pb.ServerContext ctx, $4.GetPartitionRequest request);
  $async.Future<$4.GetPartitionParentsResponse> getPartitionParents(
      $pb.ServerContext ctx, $4.GetPartitionParentsRequest request);
  $async.Future<$4.RemovePartitionResponse> removePartition(
      $pb.ServerContext ctx, $4.RemovePartitionRequest request);
  $async.Future<$4.UpdatePartitionResponse> updatePartition(
      $pb.ServerContext ctx, $4.UpdatePartitionRequest request);
  $async.Future<$4.CreatePartitionRoleResponse> createPartitionRole(
      $pb.ServerContext ctx, $4.CreatePartitionRoleRequest request);
  $async.Future<$4.ListPartitionRoleResponse> listPartitionRole(
      $pb.ServerContext ctx, $4.ListPartitionRoleRequest request);
  $async.Future<$4.UpdatePartitionRoleResponse> updatePartitionRole(
      $pb.ServerContext ctx, $4.UpdatePartitionRoleRequest request);
  $async.Future<$4.RemovePartitionRoleResponse> removePartitionRole(
      $pb.ServerContext ctx, $4.RemovePartitionRoleRequest request);
  $async.Future<$4.CreatePageResponse> createPage(
      $pb.ServerContext ctx, $4.CreatePageRequest request);
  $async.Future<$4.ListPageResponse> listPage(
      $pb.ServerContext ctx, $4.ListPageRequest request);
  $async.Future<$4.GetPageResponse> getPage(
      $pb.ServerContext ctx, $4.GetPageRequest request);
  $async.Future<$4.UpdatePageResponse> updatePage(
      $pb.ServerContext ctx, $4.UpdatePageRequest request);
  $async.Future<$4.RemovePageResponse> removePage(
      $pb.ServerContext ctx, $4.RemovePageRequest request);
  $async.Future<$4.CreateAccessResponse> createAccess(
      $pb.ServerContext ctx, $4.CreateAccessRequest request);
  $async.Future<$4.GetAccessResponse> getAccess(
      $pb.ServerContext ctx, $4.GetAccessRequest request);
  $async.Future<$4.ListAccessResponse> listAccess(
      $pb.ServerContext ctx, $4.ListAccessRequest request);
  $async.Future<$4.RemoveAccessResponse> removeAccess(
      $pb.ServerContext ctx, $4.RemoveAccessRequest request);
  $async.Future<$4.CreateAccessRoleResponse> createAccessRole(
      $pb.ServerContext ctx, $4.CreateAccessRoleRequest request);
  $async.Future<$4.ListAccessRoleResponse> listAccessRole(
      $pb.ServerContext ctx, $4.ListAccessRoleRequest request);
  $async.Future<$4.RemoveAccessRoleResponse> removeAccessRole(
      $pb.ServerContext ctx, $4.RemoveAccessRoleRequest request);
  $async.Future<$4.InviteMemberResponse> inviteMember(
      $pb.ServerContext ctx, $4.InviteMemberRequest request);
  $async.Future<$4.SetAccessRolesResponse> setAccessRoles(
      $pb.ServerContext ctx, $4.SetAccessRolesRequest request);
  $async.Future<$4.ListServiceNamespacesResponse> listServiceNamespaces(
      $pb.ServerContext ctx, $4.ListServiceNamespacesRequest request);
  $async.Future<$4.GrantPermissionResponse> grantPermission(
      $pb.ServerContext ctx, $4.GrantPermissionRequest request);
  $async.Future<$4.RevokePermissionResponse> revokePermission(
      $pb.ServerContext ctx, $4.RevokePermissionRequest request);
  $async.Future<$4.ListAdminManifestsResponse> listAdminManifests(
      $pb.ServerContext ctx, $4.ListAdminManifestsRequest request);
  $async.Future<$4.CheckPartitionSetupResponse> checkPartitionSetup(
      $pb.ServerContext ctx, $4.CheckPartitionSetupRequest request);

  $pb.GeneratedMessage createRequest($core.String methodName) {
    switch (methodName) {
      case 'GetTenant':
        return $4.GetTenantRequest();
      case 'ListTenant':
        return $4.ListTenantRequest();
      case 'CreateTenant':
        return $4.CreateTenantRequest();
      case 'UpdateTenant':
        return $4.UpdateTenantRequest();
      case 'RemoveTenant':
        return $4.RemoveTenantRequest();
      case 'ListPartition':
        return $4.ListPartitionRequest();
      case 'CreatePartition':
        return $4.CreatePartitionRequest();
      case 'GetPartition':
        return $4.GetPartitionRequest();
      case 'GetPartitionParents':
        return $4.GetPartitionParentsRequest();
      case 'RemovePartition':
        return $4.RemovePartitionRequest();
      case 'UpdatePartition':
        return $4.UpdatePartitionRequest();
      case 'CreatePartitionRole':
        return $4.CreatePartitionRoleRequest();
      case 'ListPartitionRole':
        return $4.ListPartitionRoleRequest();
      case 'UpdatePartitionRole':
        return $4.UpdatePartitionRoleRequest();
      case 'RemovePartitionRole':
        return $4.RemovePartitionRoleRequest();
      case 'CreatePage':
        return $4.CreatePageRequest();
      case 'ListPage':
        return $4.ListPageRequest();
      case 'GetPage':
        return $4.GetPageRequest();
      case 'UpdatePage':
        return $4.UpdatePageRequest();
      case 'RemovePage':
        return $4.RemovePageRequest();
      case 'CreateAccess':
        return $4.CreateAccessRequest();
      case 'GetAccess':
        return $4.GetAccessRequest();
      case 'ListAccess':
        return $4.ListAccessRequest();
      case 'RemoveAccess':
        return $4.RemoveAccessRequest();
      case 'CreateAccessRole':
        return $4.CreateAccessRoleRequest();
      case 'ListAccessRole':
        return $4.ListAccessRoleRequest();
      case 'RemoveAccessRole':
        return $4.RemoveAccessRoleRequest();
      case 'InviteMember':
        return $4.InviteMemberRequest();
      case 'SetAccessRoles':
        return $4.SetAccessRolesRequest();
      case 'ListServiceNamespaces':
        return $4.ListServiceNamespacesRequest();
      case 'GrantPermission':
        return $4.GrantPermissionRequest();
      case 'RevokePermission':
        return $4.RevokePermissionRequest();
      case 'ListAdminManifests':
        return $4.ListAdminManifestsRequest();
      case 'CheckPartitionSetup':
        return $4.CheckPartitionSetupRequest();
      default:
        throw $core.ArgumentError('Unknown method: $methodName');
    }
  }

  $async.Future<$pb.GeneratedMessage> handleCall($pb.ServerContext ctx,
      $core.String methodName, $pb.GeneratedMessage request) {
    switch (methodName) {
      case 'GetTenant':
        return getTenant(ctx, request as $4.GetTenantRequest);
      case 'ListTenant':
        return listTenant(ctx, request as $4.ListTenantRequest);
      case 'CreateTenant':
        return createTenant(ctx, request as $4.CreateTenantRequest);
      case 'UpdateTenant':
        return updateTenant(ctx, request as $4.UpdateTenantRequest);
      case 'RemoveTenant':
        return removeTenant(ctx, request as $4.RemoveTenantRequest);
      case 'ListPartition':
        return listPartition(ctx, request as $4.ListPartitionRequest);
      case 'CreatePartition':
        return createPartition(ctx, request as $4.CreatePartitionRequest);
      case 'GetPartition':
        return getPartition(ctx, request as $4.GetPartitionRequest);
      case 'GetPartitionParents':
        return getPartitionParents(
            ctx, request as $4.GetPartitionParentsRequest);
      case 'RemovePartition':
        return removePartition(ctx, request as $4.RemovePartitionRequest);
      case 'UpdatePartition':
        return updatePartition(ctx, request as $4.UpdatePartitionRequest);
      case 'CreatePartitionRole':
        return createPartitionRole(
            ctx, request as $4.CreatePartitionRoleRequest);
      case 'ListPartitionRole':
        return listPartitionRole(ctx, request as $4.ListPartitionRoleRequest);
      case 'UpdatePartitionRole':
        return updatePartitionRole(
            ctx, request as $4.UpdatePartitionRoleRequest);
      case 'RemovePartitionRole':
        return removePartitionRole(
            ctx, request as $4.RemovePartitionRoleRequest);
      case 'CreatePage':
        return createPage(ctx, request as $4.CreatePageRequest);
      case 'ListPage':
        return listPage(ctx, request as $4.ListPageRequest);
      case 'GetPage':
        return getPage(ctx, request as $4.GetPageRequest);
      case 'UpdatePage':
        return updatePage(ctx, request as $4.UpdatePageRequest);
      case 'RemovePage':
        return removePage(ctx, request as $4.RemovePageRequest);
      case 'CreateAccess':
        return createAccess(ctx, request as $4.CreateAccessRequest);
      case 'GetAccess':
        return getAccess(ctx, request as $4.GetAccessRequest);
      case 'ListAccess':
        return listAccess(ctx, request as $4.ListAccessRequest);
      case 'RemoveAccess':
        return removeAccess(ctx, request as $4.RemoveAccessRequest);
      case 'CreateAccessRole':
        return createAccessRole(ctx, request as $4.CreateAccessRoleRequest);
      case 'ListAccessRole':
        return listAccessRole(ctx, request as $4.ListAccessRoleRequest);
      case 'RemoveAccessRole':
        return removeAccessRole(ctx, request as $4.RemoveAccessRoleRequest);
      case 'InviteMember':
        return inviteMember(ctx, request as $4.InviteMemberRequest);
      case 'SetAccessRoles':
        return setAccessRoles(ctx, request as $4.SetAccessRolesRequest);
      case 'ListServiceNamespaces':
        return listServiceNamespaces(
            ctx, request as $4.ListServiceNamespacesRequest);
      case 'GrantPermission':
        return grantPermission(ctx, request as $4.GrantPermissionRequest);
      case 'RevokePermission':
        return revokePermission(ctx, request as $4.RevokePermissionRequest);
      case 'ListAdminManifests':
        return listAdminManifests(ctx, request as $4.ListAdminManifestsRequest);
      case 'CheckPartitionSetup':
        return checkPartitionSetup(
            ctx, request as $4.CheckPartitionSetupRequest);
      default:
        throw $core.ArgumentError('Unknown method: $methodName');
    }
  }

  $core.Map<$core.String, $core.dynamic> get $json => TenancyServiceBase$json;
  $core.Map<$core.String, $core.Map<$core.String, $core.dynamic>>
      get $messageJson => TenancyServiceBase$messageJson;
}
