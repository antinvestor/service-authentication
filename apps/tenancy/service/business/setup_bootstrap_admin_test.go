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

package business

import (
	"testing"

	commonv1 "buf.build/gen/go/antinvestor/common/protocolbuffers/go/common/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
)

// testServiceDescriptor builds a one-method service whose service_permissions
// namespace and admin_manifest service are as given.
func testServiceDescriptor(t *testing.T, namespace, manifestService string) protoreflect.ServiceDescriptor {
	t.Helper()
	serviceOptions := &descriptorpb.ServiceOptions{}
	proto.SetExtension(serviceOptions, commonv1.E_ServicePermissions, &commonv1.ServicePermissions{
		Namespace: namespace, Permissions: []string{"thing_view"},
	})
	proto.SetExtension(serviceOptions, commonv1.E_AdminManifest, &commonv1.AdminManifest{
		SchemaVersion: 1, Service: manifestService, AudiencePath: "/thing",
		Wizards: []*commonv1.Wizard{{Id: "w", Scope: commonv1.Scope_PARTITION}},
	})
	methodOptions := &descriptorpb.MethodOptions{}
	proto.SetExtension(methodOptions, commonv1.E_MethodPermissions, &commonv1.MethodPermissions{
		Permissions: []string{"thing_view"},
	})
	file, err := protodesc.NewFile(&descriptorpb.FileDescriptorProto{
		Name:       proto.String("thing/v1/thing.proto"),
		Package:    proto.String("thing.v1"),
		Syntax:     proto.String("proto3"),
		Dependency: []string{"common/v1/admin.proto", "common/v1/permissions.proto", "google/protobuf/empty.proto"},
		Service: []*descriptorpb.ServiceDescriptorProto{{
			Name:    proto.String("ThingService"),
			Options: serviceOptions,
			Method: []*descriptorpb.MethodDescriptorProto{{
				Name: proto.String("Get"), InputType: proto.String(".google.protobuf.Empty"),
				OutputType: proto.String(".google.protobuf.Empty"), Options: methodOptions,
			}},
		}},
	}, protoregistry.GlobalFiles)
	require.NoError(t, err)
	return file.Services().Get(0)
}

func TestTenancyAdminRegistration_ServiceMustBeTheDescriptorNamespace(t *testing.T) {
	t.Parallel()

	registration, ok, err := tenancyAdminRegistration(testServiceDescriptor(t, "service_thing", "service_thing"))
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, "service_thing", registration.Service)
	require.Equal(t, []string{"thing_view"}, registration.Procedures["/thing.v1.ThingService/Get"])

	_, _, err = tenancyAdminRegistration(testServiceDescriptor(t, "service_thing", "service_other"))
	require.ErrorIs(t, err, ErrInvalidAdminManifest)
	require.ErrorContains(t, err, "service_other")
}
