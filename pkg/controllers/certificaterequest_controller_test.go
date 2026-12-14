/*
Copyright 2025 Nokia

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package controllers

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	apiutil "github.com/cert-manager/cert-manager/pkg/api/util"
	cmapi "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	cmmeta "github.com/cert-manager/cert-manager/pkg/apis/meta/v1"
	"github.com/go-logr/logr/testr"
	"github.com/google/go-cmp/cmp"
	ncmv1 "github.com/nokia-steward/ncm-issuer/api/v1"
	"github.com/nokia-steward/ncm-issuer/pkg/cfg"
	"github.com/nokia-steward/ncm-issuer/pkg/ncmapi"
	"github.com/nokia-steward/ncm-issuer/pkg/provisioner"
	"github.com/nokia-steward/ncm-issuer/test/unit/gen"
	"github.com/stretchr/testify/require"
	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	"k8s.io/utils/clock"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

var (
	errAPINotReachable = errors.New("not reachable NCM API")
)

func TestCertificateRequestReconcile(t *testing.T) {
	type testCase struct {
		name                    string
		namespacedName          types.NamespacedName
		issuerName              types.NamespacedName
		provisioner             *gen.FakeProvisioner
		objects                 []client.Object
		err                     error
		expectedResult          ctrl.Result
		expectedConditionStatus cmmeta.ConditionStatus
		expectedConditionReason string
	}

	scheme := runtime.NewScheme()
	require.NoError(t, ncmv1.AddToScheme(scheme))
	require.NoError(t, cmapi.AddToScheme(scheme))
	require.NoError(t, v1.AddToScheme(scheme))

	clk := clock.RealClock{}

	injectProvisioner := func(name types.NamespacedName, p *gen.FakeProvisioner) *provisioner.ProvisionersMap {
		pm := provisioner.NewProvisionersMap()
		pm.AddOrReplace(name, p)
		return pm
	}

	generateCSR := func() []byte {
		keyBytes, _ := rsa.GenerateKey(rand.Reader, 2048)

		subj := pkix.Name{
			CommonName:   "ncm-cert.local",
			Country:      []string{"PL"},
			Organization: []string{"Nokia"},
		}

		template := &x509.CertificateRequest{
			Subject:            subj,
			SignatureAlgorithm: x509.SHA256WithRSA,
		}
		csrBytes, _ := x509.CreateCertificateRequest(rand.Reader, template, keyBytes)
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrBytes})
	}

	run := func(t *testing.T, tc testCase) {
		fakeClient := fake.NewClientBuilder().
			WithScheme(scheme).
			WithObjects(tc.objects...).
			WithStatusSubresource(&cmapi.CertificateRequest{}).
			Build()

		controller := &CertificateRequestReconciler{
			Client:       fakeClient,
			Scheme:       scheme,
			Clock:        clk,
			Recorder:     record.NewFakeRecorder(10),
			Provisioners: injectProvisioner(tc.issuerName, tc.provisioner),
			Log:          testr.New(t),
		}

		result, err := controller.Reconcile(context.TODO(), reconcile.Request{NamespacedName: tc.namespacedName})

		if tc.err != nil && err != nil && !strings.Contains(err.Error(), tc.err.Error()) {
			t.Errorf("%s failed; expected error containing %s; got %s", tc.name, tc.err.Error(), err.Error())
		}

		if diff := cmp.Diff(tc.expectedResult, result); diff != "" {
			t.Errorf("%s failed; returned and expected result is not the same (-want +got)\n%s", tc.name, diff)
		}

		cr := &cmapi.CertificateRequest{}
		err = fakeClient.Get(context.TODO(), tc.namespacedName, cr)
		require.NoError(t, client.IgnoreNotFound(err), "unexpected error from fake client")
		if err == nil {
			condition := apiutil.GetCertificateRequestCondition(cr, cmapi.CertificateRequestConditionReady)
			if tc.expectedConditionStatus != "" && condition != nil && tc.expectedConditionStatus != condition.Status {
				t.Errorf("%s failed; returned and expected cr status is not the same; want %s; got %s", tc.name, tc.expectedConditionStatus, condition.Status)
			}

			if tc.expectedConditionReason != "" && condition != nil && tc.expectedConditionReason != condition.Reason {
				t.Errorf("%s failed; returned and expected cr reason is not the same; want %s; got %s", tc.name, tc.expectedConditionReason, condition.Reason)
			}
		}
	}

	testCases := []testCase{
		{
			name:           "certificate-request-not-found",
			namespacedName: types.NamespacedName{Namespace: "ncm-ns", Name: "cr"},
		},
		{
			name:           "issuer-ref-foreign-group",
			namespacedName: types.NamespacedName{Namespace: "ncm-ns", Name: "cr"},
			objects: []client.Object{
				&cmapi.CertificateRequest{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "cr",
					},
					Spec: cmapi.CertificateRequestSpec{
						IssuerRef: cmmeta.IssuerReference{
							Name:  "ncm-issuer",
							Group: "foreign-issuer.ncm.nokia.com",
						},
					},
				},
			},
		},
		{
			name:           "certificate-request-marked-as-failed",
			namespacedName: types.NamespacedName{Namespace: "ncm-ns", Name: "cr"},
			issuerName:     types.NamespacedName{Namespace: "ncm-ns", Name: "ncm-issuer"},
			objects: []client.Object{
				&cmapi.CertificateRequest{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "cr",
					},
					Spec: cmapi.CertificateRequestSpec{
						IssuerRef: cmmeta.IssuerReference{
							Name:  "ncm-issuer",
							Kind:  Issuer,
							Group: ncmv1.GroupVersion.Group,
						},
					},
					Status: cmapi.CertificateRequestStatus{
						Conditions: []cmapi.CertificateRequestCondition{
							{
								Type:   cmapi.CertificateRequestConditionReady,
								Status: cmmeta.ConditionFalse,
								Reason: cmapi.CertificateRequestReasonFailed,
							},
						},
					},
				},
				&ncmv1.Issuer{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-issuer",
					},
					Spec: ncmv1.IssuerSpec{
						CAName: "ncmCA",
						Provisioner: &ncmv1.NCMProvisioner{
							MainAPI: "https://ncm-server.local:8081",
							AuthRef: &v1.SecretReference{
								Namespace: "ncm-ns",
								Name:      "ncm-auth-secret",
							},
							HealthCheckerInterval: metav1.Duration{Duration: time.Minute},
						},
					},
				},
				&v1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-auth-secret",
					},
					Data: map[string][]byte{
						"username":    []byte("ncm-user"),
						"usrPassword": []byte("ncm-user-password"),
					},
				},
			},
			provisioner:             gen.NewFakeProvisioner(),
			expectedConditionStatus: cmmeta.ConditionFalse,
			expectedConditionReason: cmapi.CertificateRequestReasonFailed,
		},
		{
			name:           "certificate-request-denied",
			namespacedName: types.NamespacedName{Namespace: "ncm-ns", Name: "cr"},
			issuerName:     types.NamespacedName{Namespace: "ncm-ns", Name: "ncm-issuer"},
			objects: []client.Object{
				&cmapi.CertificateRequest{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "cr",
					},
					Spec: cmapi.CertificateRequestSpec{
						IssuerRef: cmmeta.IssuerReference{
							Name:  "ncm-issuer",
							Kind:  Issuer,
							Group: ncmv1.GroupVersion.Group,
						},
					},
					Status: cmapi.CertificateRequestStatus{
						Conditions: []cmapi.CertificateRequestCondition{
							{
								Type:   cmapi.CertificateRequestConditionDenied,
								Status: cmmeta.ConditionTrue,
							},
						},
					},
				},
				&ncmv1.Issuer{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-issuer",
					},
					Spec: ncmv1.IssuerSpec{
						CAName: "ncmCA",
						Provisioner: &ncmv1.NCMProvisioner{
							MainAPI: "https://ncm-server.local:8081",
							AuthRef: &v1.SecretReference{
								Namespace: "ncm-ns",
								Name:      "ncm-auth-secret",
							},
							HealthCheckerInterval: metav1.Duration{Duration: time.Minute},
						},
					},
				},
				&v1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-auth-secret",
					},
					Data: map[string][]byte{
						"username":    []byte("ncm-user"),
						"usrPassword": []byte("ncm-user-password"),
					},
				},
			},
			provisioner:             gen.NewFakeProvisioner(),
			expectedConditionStatus: cmmeta.ConditionFalse,
			expectedConditionReason: cmapi.CertificateRequestReasonDenied,
		},
		{
			name:           "certificate-request-not-approved",
			namespacedName: types.NamespacedName{Namespace: "ncm-ns", Name: "cr"},
			objects: []client.Object{
				&cmapi.CertificateRequest{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "cr",
					},
					Spec: cmapi.CertificateRequestSpec{
						IssuerRef: cmmeta.IssuerReference{
							Name:  "ncm-issuer",
							Kind:  Issuer,
							Group: ncmv1.GroupVersion.Group,
						},
					},
					Status: cmapi.CertificateRequestStatus{
						Conditions: []cmapi.CertificateRequestCondition{
							{
								Type:   cmapi.CertificateRequestConditionReady,
								Status: cmmeta.ConditionUnknown,
							},
						},
					},
				},
				&ncmv1.Issuer{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-issuer",
					},
					Spec: ncmv1.IssuerSpec{
						CAName: "ncmCA",
						Provisioner: &ncmv1.NCMProvisioner{
							MainAPI: "https://ncm-server.local:8081",
							AuthRef: &v1.SecretReference{
								Namespace: "ncm-ns",
								Name:      "ncm-auth-secret",
							},
							HealthCheckerInterval: metav1.Duration{Duration: time.Minute},
						},
					},
				},
				&v1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-auth-secret",
					},
					Data: map[string][]byte{
						"username":    []byte("ncm-user"),
						"usrPassword": []byte("ncm-user-password"),
					},
				},
			},
		},
		{
			name:           "existing-certificate-found-in-data",
			namespacedName: types.NamespacedName{Namespace: "ncm-ns", Name: "cr"},
			objects: []client.Object{
				&cmapi.CertificateRequest{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "cr",
					},
					Spec: cmapi.CertificateRequestSpec{
						IssuerRef: cmmeta.IssuerReference{
							Name:  "ncm-issuer",
							Kind:  Issuer,
							Group: ncmv1.GroupVersion.Group,
						},
					},
					Status: cmapi.CertificateRequestStatus{
						Conditions: []cmapi.CertificateRequestCondition{
							{
								Type:   cmapi.CertificateRequestConditionApproved,
								Status: cmmeta.ConditionTrue,
							},
							{
								Type:   cmapi.CertificateRequestConditionReady,
								Status: cmmeta.ConditionUnknown,
							},
						},
						Certificate: []byte("existing-data"),
					},
				},
				&ncmv1.Issuer{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-issuer",
					},
					Spec: ncmv1.IssuerSpec{
						CAName: "ncmCA",
						Provisioner: &ncmv1.NCMProvisioner{
							MainAPI: "https://ncm-server.local:8081",
							AuthRef: &v1.SecretReference{
								Namespace: "ncm-ns",
								Name:      "ncm-auth-secret",
							},
							HealthCheckerInterval: metav1.Duration{Duration: time.Minute},
						},
					},
				},
				&v1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-auth-secret",
					},
					Data: map[string][]byte{
						"username":    []byte("ncm-user"),
						"usrPassword": []byte("ncm-user-password"),
					},
				},
			},
		},
		{
			name:           "cr-with-issues",
			namespacedName: types.NamespacedName{Namespace: "ncm-ns", Name: "cr"},
			objects: []client.Object{
				&cmapi.CertificateRequest{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "cr",
					},
					Spec: cmapi.CertificateRequestSpec{
						IssuerRef: cmmeta.IssuerReference{
							Name:  "ncm-issuer",
							Kind:  Issuer,
							Group: ncmv1.GroupVersion.Group,
						},
					},
					Status: cmapi.CertificateRequestStatus{
						Conditions: []cmapi.CertificateRequestCondition{
							{
								Type:   cmapi.CertificateRequestConditionApproved,
								Status: cmmeta.ConditionTrue,
							},
							{
								Type:   cmapi.CertificateRequestConditionReady,
								Status: cmmeta.ConditionUnknown,
							},
						},
					},
				},
			},
			err:                     errors.New("certificate request has issues"),
			expectedConditionStatus: cmmeta.ConditionFalse,
			expectedConditionReason: cmapi.CertificateRequestReasonFailed,
		},
		{
			name:           "issuer-ref-unknown-kind",
			namespacedName: types.NamespacedName{Namespace: "ncm-ns", Name: "cr"},
			objects: []client.Object{
				&cmapi.CertificateRequest{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "cr",
					},
					Spec: cmapi.CertificateRequestSpec{
						IssuerRef: cmmeta.IssuerReference{
							Name:  "ncm-issuer",
							Kind:  Unrecognised,
							Group: ncmv1.GroupVersion.Group,
						},
						Request: generateCSR(),
					},
					Status: cmapi.CertificateRequestStatus{
						Conditions: []cmapi.CertificateRequestCondition{
							{
								Type:   cmapi.CertificateRequestConditionApproved,
								Status: cmmeta.ConditionTrue,
							},
							{
								Type:   cmapi.CertificateRequestConditionReady,
								Status: cmmeta.ConditionUnknown,
							},
						},
					},
				},
			},
			expectedConditionStatus: cmmeta.ConditionFalse,
			expectedConditionReason: cmapi.CertificateRequestReasonFailed,
		},
		{
			name:           "issuer-not-found",
			namespacedName: types.NamespacedName{Namespace: "ncm-ns", Name: "cr"},
			objects: []client.Object{
				&cmapi.CertificateRequest{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "cr",
					},
					Spec: cmapi.CertificateRequestSpec{
						IssuerRef: cmmeta.IssuerReference{
							Name:  "ncm-issuer",
							Kind:  Issuer,
							Group: ncmv1.GroupVersion.Group,
						},
						Request: generateCSR(),
					},
					Status: cmapi.CertificateRequestStatus{
						Conditions: []cmapi.CertificateRequestCondition{
							{
								Type:   cmapi.CertificateRequestConditionApproved,
								Status: cmmeta.ConditionTrue,
							},
							{
								Type:   cmapi.CertificateRequestConditionReady,
								Status: cmmeta.ConditionUnknown,
							},
						},
					},
				},
			},
			err:                     errFailedGetIssuer,
			expectedConditionStatus: cmmeta.ConditionFalse,
			expectedConditionReason: cmapi.CertificateRequestReasonPending,
		},
		{
			name:           "cluster-issuer-not-found",
			namespacedName: types.NamespacedName{Namespace: "ncm-ns", Name: "cr"},
			objects: []client.Object{
				&cmapi.CertificateRequest{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "cr",
					},
					Spec: cmapi.CertificateRequestSpec{
						IssuerRef: cmmeta.IssuerReference{
							Name:  "ncm-issuer",
							Kind:  ClusterIssuer,
							Group: ncmv1.GroupVersion.Group,
						},
						Request: generateCSR(),
					},
					Status: cmapi.CertificateRequestStatus{
						Conditions: []cmapi.CertificateRequestCondition{
							{
								Type:   cmapi.CertificateRequestConditionApproved,
								Status: cmmeta.ConditionTrue,
							},
							{
								Type:   cmapi.CertificateRequestConditionReady,
								Status: cmmeta.ConditionUnknown,
							},
						},
					},
				},
			},
			err:                     errFailedGetIssuer,
			expectedConditionStatus: cmmeta.ConditionFalse,
			expectedConditionReason: cmapi.CertificateRequestReasonPending,
		},
		{
			name:           "issuer-not-ready",
			namespacedName: types.NamespacedName{Namespace: "ncm-ns", Name: "cr"},
			objects: []client.Object{
				&cmapi.CertificateRequest{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "cr",
					},
					Spec: cmapi.CertificateRequestSpec{
						IssuerRef: cmmeta.IssuerReference{
							Name:  "ncm-issuer",
							Kind:  Issuer,
							Group: ncmv1.GroupVersion.Group,
						},
						Request: generateCSR(),
					},
					Status: cmapi.CertificateRequestStatus{
						Conditions: []cmapi.CertificateRequestCondition{
							{
								Type:   cmapi.CertificateRequestConditionApproved,
								Status: cmmeta.ConditionTrue,
							},
							{
								Type:   cmapi.CertificateRequestConditionReady,
								Status: cmmeta.ConditionUnknown,
							},
						},
					},
				},
				&ncmv1.Issuer{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-issuer",
					},
					Status: ncmv1.IssuerStatus{
						Conditions: []ncmv1.IssuerCondition{
							{
								Type:   ncmv1.IssuerConditionReady,
								Status: ncmv1.ConditionFalse,
							},
						},
					},
				},
			},
			err:                     errIssuerNotReady,
			expectedConditionStatus: cmmeta.ConditionFalse,
			expectedConditionReason: cmapi.CertificateRequestReasonPending,
		},
		{
			name:           "provisioner-resource-missing",
			namespacedName: types.NamespacedName{Namespace: "ncm-ns", Name: "cr"},
			objects: []client.Object{
				&cmapi.CertificateRequest{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "cr",
					},
					Spec: cmapi.CertificateRequestSpec{
						IssuerRef: cmmeta.IssuerReference{
							Name:  "ncm-issuer",
							Kind:  Issuer,
							Group: ncmv1.GroupVersion.Group,
						},
						Request: generateCSR(),
					},
					Status: cmapi.CertificateRequestStatus{
						Conditions: []cmapi.CertificateRequestCondition{
							{
								Type:   cmapi.CertificateRequestConditionApproved,
								Status: cmmeta.ConditionTrue,
							},
							{
								Type:   cmapi.CertificateRequestConditionReady,
								Status: cmmeta.ConditionUnknown,
							},
						},
					},
				},
				&ncmv1.Issuer{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-issuer",
					},
					Spec: ncmv1.IssuerSpec{
						CAName: "ncmCA",
						Provisioner: &ncmv1.NCMProvisioner{
							MainAPI: "https://ncm-server.local:8081",
							AuthRef: &v1.SecretReference{
								Namespace: "ncm-ns",
								Name:      "ncm-auth-secret",
							},
							HealthCheckerInterval: metav1.Duration{Duration: time.Minute},
						},
					},
					Status: ncmv1.IssuerStatus{
						Conditions: []ncmv1.IssuerCondition{
							{
								Type:   ncmv1.IssuerConditionReady,
								Status: ncmv1.ConditionTrue,
							},
						},
					},
				},
				&v1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-auth-secret",
					},
					Data: map[string][]byte{
						"username":    []byte("ncm-user"),
						"usrPassword": []byte("ncm-user-password"),
					},
				},
			},
			err:                     errFailedGetProvisioner,
			expectedConditionStatus: cmmeta.ConditionFalse,
			expectedConditionReason: cmapi.CertificateRequestReasonPending,
		},
		{
			name:           "certificate-object-not-found",
			namespacedName: types.NamespacedName{Namespace: "ncm-ns", Name: "cr"},
			issuerName:     types.NamespacedName{Namespace: "ncm-ns", Name: "ncm-issuer"},
			objects: []client.Object{
				&cmapi.CertificateRequest{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "cr",
					},
					Spec: cmapi.CertificateRequestSpec{
						IssuerRef: cmmeta.IssuerReference{
							Name:  "ncm-issuer",
							Kind:  Issuer,
							Group: ncmv1.GroupVersion.Group,
						},
						Request: generateCSR(),
					},
					Status: cmapi.CertificateRequestStatus{
						Conditions: []cmapi.CertificateRequestCondition{
							{
								Type:   cmapi.CertificateRequestConditionApproved,
								Status: cmmeta.ConditionTrue,
							},
							{
								Type:   cmapi.CertificateRequestConditionReady,
								Status: cmmeta.ConditionUnknown,
							},
						},
					},
				},
				&ncmv1.Issuer{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-issuer",
					},
					Spec: ncmv1.IssuerSpec{
						CAName: "ncmCA",
						Provisioner: &ncmv1.NCMProvisioner{
							MainAPI: "https://ncm-server.local:8081",
							AuthRef: &v1.SecretReference{
								Namespace: "ncm-ns",
								Name:      "ncm-auth-secret",
							},
							HealthCheckerInterval: metav1.Duration{Duration: time.Minute},
						},
					},
					Status: ncmv1.IssuerStatus{
						Conditions: []ncmv1.IssuerCondition{
							{
								Type:   ncmv1.IssuerConditionReady,
								Status: ncmv1.ConditionTrue,
							},
						},
					},
				},
				&v1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-auth-secret",
					},
					Data: map[string][]byte{
						"username":    []byte("ncm-user"),
						"usrPassword": []byte("ncm-user-password"),
					},
				},
			},
			provisioner:             gen.NewFakeProvisioner(),
			err:                     errors.New("certificate object not found"),
			expectedConditionStatus: cmmeta.ConditionFalse,
			expectedConditionReason: cmapi.CertificateRequestReasonFailed,
		},
		{
			name:           "not-reachable-api-during-signing",
			namespacedName: types.NamespacedName{Namespace: "ncm-ns", Name: "cr"},
			issuerName:     types.NamespacedName{Namespace: "ncm-ns", Name: "ncm-issuer"},
			objects: []client.Object{
				func() *cmapi.CertificateRequest {
					cr := &cmapi.CertificateRequest{
						ObjectMeta: metav1.ObjectMeta{
							Namespace: "ncm-ns",
							Name:      "cr",
						},
						Spec: cmapi.CertificateRequestSpec{
							IssuerRef: cmmeta.IssuerReference{
								Name:  "ncm-issuer",
								Kind:  Issuer,
								Group: ncmv1.GroupVersion.Group,
							},
							Request: generateCSR(),
						},
						Status: cmapi.CertificateRequestStatus{
							Conditions: []cmapi.CertificateRequestCondition{
								{
									Type:   cmapi.CertificateRequestConditionApproved,
									Status: cmmeta.ConditionTrue,
								},
								{
									Type:   cmapi.CertificateRequestConditionReady,
									Status: cmmeta.ConditionUnknown,
								},
							},
						},
					}
					cr.Annotations = map[string]string{
						cmapi.CertificateNameKey: "ncm-cert",
					}
					return cr
				}(),
				&ncmv1.Issuer{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-issuer",
					},
					Spec: ncmv1.IssuerSpec{
						CAName: "ncmCA",
						Provisioner: &ncmv1.NCMProvisioner{
							MainAPI: "https://ncm-server.local:8081",
							AuthRef: &v1.SecretReference{
								Namespace: "ncm-ns",
								Name:      "ncm-auth-secret",
							},
							HealthCheckerInterval: metav1.Duration{Duration: time.Minute},
						},
					},
					Status: ncmv1.IssuerStatus{
						Conditions: []ncmv1.IssuerCondition{
							{
								Type:   ncmv1.IssuerConditionReady,
								Status: ncmv1.ConditionTrue,
							},
						},
					},
				},
				&v1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-auth-secret",
					},
					Data: map[string][]byte{
						"username":    []byte("ncm-user"),
						"usrPassword": []byte("ncm-user-password"),
					},
				},
				&cmapi.Certificate{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-cert",
					},
					Spec: cmapi.CertificateSpec{
						CommonName: "ncm-cert.local",
						IssuerRef: cmmeta.IssuerReference{
							Name:  "ncm-issuer",
							Kind:  Issuer,
							Group: ncmv1.GroupVersion.Group,
						},
						PrivateKey: &cmapi.CertificatePrivateKey{
							RotationPolicy: "Always",
						},
						SecretName: "ncm-cert-tls",
					},
					Status: cmapi.CertificateStatus{
						Revision: func() *int {
							value := 1
							return &value
						}(),
					},
				},
				&v1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-cert-tls",
					},
					Data: map[string][]byte{
						"tls": []byte("random-bytes"),
					},
				},
				&v1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-cert-details",
					},
					Data: map[string][]byte{
						"cert-id": []byte("random-id"),
					},
				},
			},
			provisioner: gen.NewFakeProvisioner(
				gen.SetFakeProvisionerSignError(errAPINotReachable)),
			err: errAPINotReachable,
			expectedResult: ctrl.Result{
				RequeueAfter: APIErrorRequeueTime,
			},
			expectedConditionStatus: cmmeta.ConditionFalse,
			expectedConditionReason: cmapi.CertificateRequestReasonPending,
		},
		{
			name:           "csr-status-approved",
			namespacedName: types.NamespacedName{Namespace: "ncm-ns", Name: "cr"},
			issuerName:     types.NamespacedName{Namespace: "ncm-ns", Name: "ncm-issuer"},
			objects: []client.Object{
				func() *cmapi.CertificateRequest {
					cr := &cmapi.CertificateRequest{
						ObjectMeta: metav1.ObjectMeta{
							Namespace: "ncm-ns",
							Name:      "cr",
						},
						Spec: cmapi.CertificateRequestSpec{
							IssuerRef: cmmeta.IssuerReference{
								Name:  "ncm-issuer",
								Kind:  Issuer,
								Group: ncmv1.GroupVersion.Group,
							},
							Request: generateCSR(),
						},
						Status: cmapi.CertificateRequestStatus{
							Conditions: []cmapi.CertificateRequestCondition{
								{
									Type:   cmapi.CertificateRequestConditionApproved,
									Status: cmmeta.ConditionTrue,
								},
								{
									Type:   cmapi.CertificateRequestConditionReady,
									Status: cmmeta.ConditionUnknown,
								},
							},
						},
					}
					cr.Annotations = map[string]string{
						cmapi.CertificateNameKey: "ncm-cert",
					}
					return cr
				}(),
				&ncmv1.Issuer{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-issuer",
					},
					Spec: ncmv1.IssuerSpec{
						CAName: "ncmCA",
						Provisioner: &ncmv1.NCMProvisioner{
							MainAPI: "https://ncm-server.local:8081",
							AuthRef: &v1.SecretReference{
								Namespace: "ncm-ns",
								Name:      "ncm-auth-secret",
							},
							HealthCheckerInterval: metav1.Duration{Duration: time.Minute},
						},
					},
					Status: ncmv1.IssuerStatus{
						Conditions: []ncmv1.IssuerCondition{
							{
								Type:   ncmv1.IssuerConditionReady,
								Status: ncmv1.ConditionTrue,
							},
						},
					},
				},
				&v1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-auth-secret",
					},
					Data: map[string][]byte{
						"username":    []byte("ncm-user"),
						"usrPassword": []byte("ncm-user-password"),
					},
				},
				&cmapi.Certificate{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-cert",
					},
					Spec: cmapi.CertificateSpec{
						CommonName: "ncm-cert.local",
						IssuerRef: cmmeta.IssuerReference{
							Name:  "ncm-issuer",
							Kind:  Issuer,
							Group: ncmv1.GroupVersion.Group,
						},
						PrivateKey: &cmapi.CertificatePrivateKey{
							RotationPolicy: "Always",
						},
						SecretName: "ncm-cert-tls",
					},
					Status: cmapi.CertificateStatus{
						Revision: func() *int {
							value := 1
							return &value
						}(),
					},
				},
				&v1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-cert-tls",
					},
					Data: map[string][]byte{
						"tls": []byte("random-bytes"),
					},
				},
				&v1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-cert-details",
					},
					Data: map[string][]byte{
						"cert-id": []byte("random-id"),
					},
				},
			},
			provisioner: gen.NewFakeProvisioner(
				gen.SetFakeProvisionerSignError(provisioner.ErrCSRNotAccepted)),
			err: provisioner.ErrCSRNotAccepted,
			expectedResult: ctrl.Result{
				RequeueAfter: CSRRequeueTime,
			},
			expectedConditionStatus: cmmeta.ConditionFalse,
			expectedConditionReason: cmapi.CertificateRequestReasonPending,
		},
		{
			name:           "csr-status-rejected",
			namespacedName: types.NamespacedName{Namespace: "ncm-ns", Name: "cr"},
			issuerName:     types.NamespacedName{Namespace: "ncm-ns", Name: "ncm-issuer"},
			objects: []client.Object{
				func() *cmapi.CertificateRequest {
					cr := &cmapi.CertificateRequest{
						ObjectMeta: metav1.ObjectMeta{
							Namespace: "ncm-ns",
							Name:      "cr",
						},
						Spec: cmapi.CertificateRequestSpec{
							IssuerRef: cmmeta.IssuerReference{
								Name:  "ncm-issuer",
								Kind:  Issuer,
								Group: ncmv1.GroupVersion.Group,
							},
							Request: generateCSR(),
						},
						Status: cmapi.CertificateRequestStatus{
							Conditions: []cmapi.CertificateRequestCondition{
								{
									Type:   cmapi.CertificateRequestConditionApproved,
									Status: cmmeta.ConditionTrue,
								},
								{
									Type:   cmapi.CertificateRequestConditionReady,
									Status: cmmeta.ConditionUnknown,
								},
							},
						},
					}
					cr.Annotations = map[string]string{
						cmapi.CertificateNameKey: "ncm-cert",
					}
					return cr
				}(),
				&ncmv1.Issuer{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-issuer",
					},
					Spec: ncmv1.IssuerSpec{
						CAName: "ncmCA",
						Provisioner: &ncmv1.NCMProvisioner{
							MainAPI: "https://ncm-server.local:8081",
							AuthRef: &v1.SecretReference{
								Namespace: "ncm-ns",
								Name:      "ncm-auth-secret",
							},
							HealthCheckerInterval: metav1.Duration{Duration: time.Minute},
						},
					},
					Status: ncmv1.IssuerStatus{
						Conditions: []ncmv1.IssuerCondition{
							{
								Type:   ncmv1.IssuerConditionReady,
								Status: ncmv1.ConditionTrue,
							},
						},
					},
				},
				&v1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-auth-secret",
					},
					Data: map[string][]byte{
						"username":    []byte("ncm-user"),
						"usrPassword": []byte("ncm-user-password"),
					},
				},
				&cmapi.Certificate{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-cert",
					},
					Spec: cmapi.CertificateSpec{
						CommonName: "ncm-cert.local",
						IssuerRef: cmmeta.IssuerReference{
							Name:  "ncm-issuer",
							Kind:  Issuer,
							Group: ncmv1.GroupVersion.Group,
						},
						PrivateKey: &cmapi.CertificatePrivateKey{
							RotationPolicy: "Always",
						},
						SecretName: "ncm-cert-tls",
					},
					Status: cmapi.CertificateStatus{
						Revision: func() *int {
							value := 1
							return &value
						}(),
					},
				},
				&v1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-cert-tls",
					},
					Data: map[string][]byte{
						"tls": []byte("random-bytes"),
					},
				},
				&v1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-cert-details",
					},
					Data: map[string][]byte{
						"cert-id": []byte("random-id"),
					},
				},
			},
			provisioner: gen.NewFakeProvisioner(
				gen.SetFakeProvisionerSignError(provisioner.ErrCSRRejected)),
			err:                     provisioner.ErrCSRRejected,
			expectedConditionStatus: cmmeta.ConditionFalse,
			expectedConditionReason: cmapi.CertificateRequestReasonDenied,
		},
		{
			name:           "exceeded-single-csr-check-limit",
			namespacedName: types.NamespacedName{Namespace: "ncm-ns", Name: "cr"},
			issuerName:     types.NamespacedName{Namespace: "ncm-ns", Name: "ncm-issuer"},
			objects: []client.Object{
				func() *cmapi.CertificateRequest {
					cr := &cmapi.CertificateRequest{
						ObjectMeta: metav1.ObjectMeta{
							Namespace: "ncm-ns",
							Name:      "cr",
						},
						Spec: cmapi.CertificateRequestSpec{
							IssuerRef: cmmeta.IssuerReference{
								Name:  "ncm-issuer",
								Kind:  Issuer,
								Group: ncmv1.GroupVersion.Group,
							},
							Request: generateCSR(),
						},
						Status: cmapi.CertificateRequestStatus{
							Conditions: []cmapi.CertificateRequestCondition{
								{
									Type:   cmapi.CertificateRequestConditionApproved,
									Status: cmmeta.ConditionTrue,
								},
								{
									Type:   cmapi.CertificateRequestConditionReady,
									Status: cmmeta.ConditionUnknown,
								},
							},
						},
					}
					cr.Annotations = map[string]string{
						cmapi.CertificateNameKey: "ncm-cert",
					}
					return cr
				}(),
				&ncmv1.Issuer{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-issuer",
					},
					Spec: ncmv1.IssuerSpec{
						CAName: "ncmCA",
						Provisioner: &ncmv1.NCMProvisioner{
							MainAPI: "https://ncm-server.local:8081",
							AuthRef: &v1.SecretReference{
								Namespace: "ncm-ns",
								Name:      "ncm-auth-secret",
							},
							HealthCheckerInterval: metav1.Duration{Duration: time.Minute},
						},
					},
					Status: ncmv1.IssuerStatus{
						Conditions: []ncmv1.IssuerCondition{
							{
								Type:   ncmv1.IssuerConditionReady,
								Status: ncmv1.ConditionTrue,
							},
						},
					},
				},
				&v1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-auth-secret",
					},
					Data: map[string][]byte{
						"username":    []byte("ncm-user"),
						"usrPassword": []byte("ncm-user-password"),
					},
				},
				&cmapi.Certificate{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-cert",
					},
					Spec: cmapi.CertificateSpec{
						CommonName: "ncm-cert.local",
						IssuerRef: cmmeta.IssuerReference{
							Name:  "ncm-issuer",
							Kind:  Issuer,
							Group: ncmv1.GroupVersion.Group,
						},
						PrivateKey: &cmapi.CertificatePrivateKey{
							RotationPolicy: "Always",
						},
						SecretName: "ncm-cert-tls",
					},
					Status: cmapi.CertificateStatus{
						Revision: func() *int {
							value := 1
							return &value
						}(),
					},
				},
				&v1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-cert-tls",
					},
					Data: map[string][]byte{
						"tls": []byte("random-bytes"),
					},
				},
				&v1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-cert-details",
					},
					Data: map[string][]byte{
						"cert-id": []byte("random-id"),
					},
				},
			},
			provisioner: gen.NewFakeProvisioner(
				gen.SetFakeProvisionerSignError(provisioner.ErrCSRCheckLimitExceeded)),
			err:                     provisioner.ErrCSRCheckLimitExceeded,
			expectedConditionStatus: cmmeta.ConditionFalse,
			expectedConditionReason: cmapi.CertificateRequestReasonDenied,
		},
		{
			name:           "csr-unexpected-error",
			namespacedName: types.NamespacedName{Namespace: "ncm-ns", Name: "cr"},
			issuerName:     types.NamespacedName{Namespace: "ncm-ns", Name: "ncm-issuer"},
			objects: []client.Object{
				func() *cmapi.CertificateRequest {
					cr := &cmapi.CertificateRequest{
						ObjectMeta: metav1.ObjectMeta{
							Namespace: "ncm-ns",
							Name:      "cr",
						},
						Spec: cmapi.CertificateRequestSpec{
							IssuerRef: cmmeta.IssuerReference{
								Name:  "ncm-issuer",
								Kind:  Issuer,
								Group: ncmv1.GroupVersion.Group,
							},
							Request: generateCSR(),
						},
						Status: cmapi.CertificateRequestStatus{
							Conditions: []cmapi.CertificateRequestCondition{
								{
									Type:   cmapi.CertificateRequestConditionApproved,
									Status: cmmeta.ConditionTrue,
								},
								{
									Type:   cmapi.CertificateRequestConditionReady,
									Status: cmmeta.ConditionUnknown,
								},
							},
						},
					}
					cr.Annotations = map[string]string{
						cmapi.CertificateNameKey: "ncm-cert",
					}
					return cr
				}(),
				&ncmv1.Issuer{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-issuer",
					},
					Spec: ncmv1.IssuerSpec{
						CAName: "ncmCA",
						Provisioner: &ncmv1.NCMProvisioner{
							MainAPI: "https://ncm-server.local:8081",
							AuthRef: &v1.SecretReference{
								Namespace: "ncm-ns",
								Name:      "ncm-auth-secret",
							},
							HealthCheckerInterval: metav1.Duration{Duration: time.Minute},
						},
					},
					Status: ncmv1.IssuerStatus{
						Conditions: []ncmv1.IssuerCondition{
							{
								Type:   ncmv1.IssuerConditionReady,
								Status: ncmv1.ConditionTrue,
							},
						},
					},
				},
				&v1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-auth-secret",
					},
					Data: map[string][]byte{
						"username":    []byte("ncm-user"),
						"usrPassword": []byte("ncm-user-password"),
					},
				},
				&cmapi.Certificate{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-cert",
					},
					Spec: cmapi.CertificateSpec{
						CommonName: "ncm-cert.local",
						IssuerRef: cmmeta.IssuerReference{
							Name:  "ncm-issuer",
							Kind:  Issuer,
							Group: ncmv1.GroupVersion.Group,
						},
						PrivateKey: &cmapi.CertificatePrivateKey{
							RotationPolicy: "Always",
						},
						SecretName: "ncm-cert-tls",
					},
					Status: cmapi.CertificateStatus{
						Revision: func() *int {
							value := 1
							return &value
						}(),
					},
				},
				&v1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-cert-tls",
					},
					Data: map[string][]byte{
						"tls": []byte("random-bytes"),
					},
				},
				&v1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-cert-details",
					},
					Data: map[string][]byte{
						"cert-id": []byte("random-id"),
					},
				},
			},
			provisioner: gen.NewFakeProvisioner(
				gen.SetFakeProvisionerSignError(errors.New("unexpected"))),
			err:                     errors.New("unexpected"),
			expectedConditionStatus: cmmeta.ConditionFalse,
			expectedConditionReason: cmapi.CertificateRequestReasonPending,
		},
		{
			name:           "issuer-success-sign",
			namespacedName: types.NamespacedName{Namespace: "ncm-ns", Name: "cr"},
			issuerName:     types.NamespacedName{Namespace: "ncm-ns", Name: "ncm-issuer"},
			objects: []client.Object{
				func() *cmapi.CertificateRequest {
					cr := &cmapi.CertificateRequest{
						ObjectMeta: metav1.ObjectMeta{
							Namespace: "ncm-ns",
							Name:      "cr",
						},
						Spec: cmapi.CertificateRequestSpec{
							IssuerRef: cmmeta.IssuerReference{
								Name:  "ncm-issuer",
								Kind:  Issuer,
								Group: ncmv1.GroupVersion.Group,
							},
							Request: generateCSR(),
						},
						Status: cmapi.CertificateRequestStatus{
							Conditions: []cmapi.CertificateRequestCondition{
								{
									Type:   cmapi.CertificateRequestConditionApproved,
									Status: cmmeta.ConditionTrue,
								},
								{
									Type:   cmapi.CertificateRequestConditionReady,
									Status: cmmeta.ConditionUnknown,
								},
							},
						},
					}
					cr.Annotations = map[string]string{
						cmapi.CertificateNameKey: "ncm-cert",
					}
					return cr
				}(),
				&ncmv1.Issuer{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-issuer",
					},
					Spec: ncmv1.IssuerSpec{
						CAName: "ncmCA",
						Provisioner: &ncmv1.NCMProvisioner{
							MainAPI: "https://ncm-server.local:8081",
							AuthRef: &v1.SecretReference{
								Namespace: "ncm-ns",
								Name:      "ncm-auth-secret",
							},
							HealthCheckerInterval: metav1.Duration{Duration: time.Minute},
						},
					},
					Status: ncmv1.IssuerStatus{
						Conditions: []ncmv1.IssuerCondition{
							{
								Type:   ncmv1.IssuerConditionReady,
								Status: ncmv1.ConditionTrue,
							},
						},
					},
				},
				&v1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-auth-secret",
					},
					Data: map[string][]byte{
						"username":    []byte("ncm-user"),
						"usrPassword": []byte("ncm-user-password"),
					},
				},
				&cmapi.Certificate{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-cert",
					},
					Spec: cmapi.CertificateSpec{
						CommonName: "ncm-cert.local",
						IssuerRef: cmmeta.IssuerReference{
							Name:  "ncm-issuer",
							Kind:  Issuer,
							Group: ncmv1.GroupVersion.Group,
						},
						PrivateKey: &cmapi.CertificatePrivateKey{
							RotationPolicy: "Always",
						},
						SecretName: "ncm-cert-tls",
					},
					Status: cmapi.CertificateStatus{
						Revision: func() *int {
							value := 1
							return &value
						}(),
					},
				},
				&v1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-cert-tls",
					},
					Data: map[string][]byte{
						"tls": []byte("random-bytes"),
					},
				},
				&v1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-cert-details",
					},
					Data: map[string][]byte{
						"cert-id": []byte("random-id"),
					},
				},
			},
			provisioner: gen.NewFakeProvisioner(
				gen.SetFakeProvisionerSign([]byte("ca"), []byte("tls"), "random-id")),
			expectedConditionStatus: cmmeta.ConditionTrue,
			expectedConditionReason: cmapi.CertificateRequestReasonIssued,
		},
		{
			name:           "issuer-success-sign-not-existing-secret",
			namespacedName: types.NamespacedName{Namespace: "ncm-ns", Name: "cr"},
			issuerName:     types.NamespacedName{Namespace: "ncm-ns", Name: "ncm-issuer"},
			objects: []client.Object{
				func() *cmapi.CertificateRequest {
					cr := &cmapi.CertificateRequest{
						ObjectMeta: metav1.ObjectMeta{
							Namespace: "ncm-ns",
							Name:      "cr",
						},
						Spec: cmapi.CertificateRequestSpec{
							IssuerRef: cmmeta.IssuerReference{
								Name:  "ncm-issuer",
								Kind:  Issuer,
								Group: ncmv1.GroupVersion.Group,
							},
							Request: generateCSR(),
						},
						Status: cmapi.CertificateRequestStatus{
							Conditions: []cmapi.CertificateRequestCondition{
								{
									Type:   cmapi.CertificateRequestConditionApproved,
									Status: cmmeta.ConditionTrue,
								},
								{
									Type:   cmapi.CertificateRequestConditionReady,
									Status: cmmeta.ConditionUnknown,
								},
							},
						},
					}
					cr.Annotations = map[string]string{
						cmapi.CertificateNameKey: "ncm-cert",
					}
					return cr
				}(),
				&ncmv1.Issuer{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-issuer",
					},
					Spec: ncmv1.IssuerSpec{
						CAName: "ncmCA",
						Provisioner: &ncmv1.NCMProvisioner{
							MainAPI: "https://ncm-server.local:8081",
							AuthRef: &v1.SecretReference{
								Namespace: "ncm-ns",
								Name:      "ncm-auth-secret",
							},
							HealthCheckerInterval: metav1.Duration{Duration: time.Minute},
						},
					},
					Status: ncmv1.IssuerStatus{
						Conditions: []ncmv1.IssuerCondition{
							{
								Type:   ncmv1.IssuerConditionReady,
								Status: ncmv1.ConditionTrue,
							},
						},
					},
				},
				&v1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-auth-secret",
					},
					Data: map[string][]byte{
						"username":    []byte("ncm-user"),
						"usrPassword": []byte("ncm-user-password"),
					},
				},
				&cmapi.Certificate{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-cert",
					},
					Spec: cmapi.CertificateSpec{
						CommonName: "ncm-cert.local",
						IssuerRef: cmmeta.IssuerReference{
							Name:  "ncm-issuer",
							Kind:  Issuer,
							Group: ncmv1.GroupVersion.Group,
						},
						PrivateKey: &cmapi.CertificatePrivateKey{
							RotationPolicy: "Always",
						},
						SecretName: "ncm-cert-tls",
					},
					Status: cmapi.CertificateStatus{
						Revision: func() *int {
							value := 1
							return &value
						}(),
					},
				},
				&v1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-cert-tls",
					},
					Data: map[string][]byte{
						"tls": []byte("random-bytes"),
					},
				},
			},
			provisioner: gen.NewFakeProvisioner(
				gen.SetFakeProvisionerSign([]byte("ca"), []byte("tls"), "random-id")),
			expectedConditionStatus: cmmeta.ConditionTrue,
			expectedConditionReason: cmapi.CertificateRequestReasonIssued,
		},
		{
			name:           "issuer-success-sign-manual-rotation",
			namespacedName: types.NamespacedName{Namespace: "ncm-ns", Name: "cr"},
			issuerName:     types.NamespacedName{Namespace: "ncm-ns", Name: "ncm-issuer"},
			objects: []client.Object{
				func() *cmapi.CertificateRequest {
					cr := &cmapi.CertificateRequest{
						ObjectMeta: metav1.ObjectMeta{
							Namespace: "ncm-ns",
							Name:      "cr",
						},
						Spec: cmapi.CertificateRequestSpec{
							IssuerRef: cmmeta.IssuerReference{
								Name:  "ncm-issuer",
								Kind:  Issuer,
								Group: ncmv1.GroupVersion.Group,
							},
							Request: generateCSR(),
						},
						Status: cmapi.CertificateRequestStatus{
							Conditions: []cmapi.CertificateRequestCondition{
								{
									Type:   cmapi.CertificateRequestConditionApproved,
									Status: cmmeta.ConditionTrue,
								},
								{
									Type:   cmapi.CertificateRequestConditionReady,
									Status: cmmeta.ConditionUnknown,
								},
							},
						},
					}
					cr.Annotations = map[string]string{
						cmapi.CertificateNameKey: "ncm-cert",
					}
					return cr
				}(),
				&ncmv1.Issuer{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-issuer",
					},
					Spec: ncmv1.IssuerSpec{
						CAName: "ncmCA",
						Provisioner: &ncmv1.NCMProvisioner{
							MainAPI: "https://ncm-server.local:8081",
							AuthRef: &v1.SecretReference{
								Namespace: "ncm-ns",
								Name:      "ncm-auth-secret",
							},
							HealthCheckerInterval: metav1.Duration{Duration: time.Minute},
						},
					},
					Status: ncmv1.IssuerStatus{
						Conditions: []ncmv1.IssuerCondition{
							{
								Type:   ncmv1.IssuerConditionReady,
								Status: ncmv1.ConditionTrue,
							},
						},
					},
				},
				&v1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-auth-secret",
					},
					Data: map[string][]byte{
						"username":    []byte("ncm-user"),
						"usrPassword": []byte("ncm-user-password"),
					},
				},
				&cmapi.Certificate{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-cert",
					},
					Spec: cmapi.CertificateSpec{
						CommonName: "ncm-cert.local",
						IssuerRef: cmmeta.IssuerReference{
							Name:  "ncm-issuer",
							Kind:  Issuer,
							Group: ncmv1.GroupVersion.Group,
						},
						PrivateKey: &cmapi.CertificatePrivateKey{
							RotationPolicy: cmapi.RotationPolicyNever,
						},
						SecretName: "ncm-cert-tls",
					},
					Status: cmapi.CertificateStatus{
						Revision: func() *int {
							value := 1
							return &value
						}(),
					},
				},
				&v1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-cert-details",
					},
					Data: map[string][]byte{
						"cert-id": []byte("random-id"),
					},
				},
			},
			provisioner: gen.NewFakeProvisioner(
				gen.SetFakeProvisionerSign([]byte("ca"), []byte("tls"), "random-id")),
			expectedConditionStatus: cmmeta.ConditionTrue,
			expectedConditionReason: cmapi.CertificateRequestReasonIssued,
		},
		{
			name:           "cluster-issuer-success-sign",
			namespacedName: types.NamespacedName{Namespace: "ncm-ns", Name: "cr"},
			issuerName:     types.NamespacedName{Namespace: "", Name: "ncm-cluster-issuer"},
			objects: []client.Object{
				func() *cmapi.CertificateRequest {
					cr := &cmapi.CertificateRequest{
						ObjectMeta: metav1.ObjectMeta{
							Namespace: "ncm-ns",
							Name:      "cr",
						},
						Spec: cmapi.CertificateRequestSpec{
							IssuerRef: cmmeta.IssuerReference{
								Name:  "ncm-cluster-issuer",
								Kind:  ClusterIssuer,
								Group: ncmv1.GroupVersion.Group,
							},
							Request: generateCSR(),
						},
						Status: cmapi.CertificateRequestStatus{
							Conditions: []cmapi.CertificateRequestCondition{
								{
									Type:   cmapi.CertificateRequestConditionApproved,
									Status: cmmeta.ConditionTrue,
								},
								{
									Type:   cmapi.CertificateRequestConditionReady,
									Status: cmmeta.ConditionUnknown,
								},
							},
						},
					}
					cr.Annotations = map[string]string{
						cmapi.CertificateNameKey: "ncm-cert",
					}
					return cr
				}(),
				&ncmv1.ClusterIssuer{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "",
						Name:      "ncm-cluster-issuer",
					},
					Spec: ncmv1.IssuerSpec{
						CAName: "ncmCA",
						Provisioner: &ncmv1.NCMProvisioner{
							MainAPI: "https://ncm-server.local:8081",
							AuthRef: &v1.SecretReference{
								Namespace: metav1.NamespaceDefault,
								Name:      "ncm-auth-secret",
							},
							HealthCheckerInterval: metav1.Duration{Duration: time.Minute},
						},
					},
					Status: ncmv1.IssuerStatus{
						Conditions: []ncmv1.IssuerCondition{
							{
								Type:   ncmv1.IssuerConditionReady,
								Status: ncmv1.ConditionTrue,
							},
						},
					},
				},
				&v1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: metav1.NamespaceDefault,
						Name:      "ncm-auth-secret",
					},
					Data: map[string][]byte{
						"username":    []byte("ncm-user"),
						"usrPassword": []byte("ncm-user-password"),
					},
				},
				&cmapi.Certificate{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-cert",
					},
					Spec: cmapi.CertificateSpec{
						CommonName: "ncm-cert.local",
						IssuerRef: cmmeta.IssuerReference{
							Name:  "ncm-issuer",
							Kind:  ClusterIssuer,
							Group: ncmv1.GroupVersion.Group,
						},
						PrivateKey: &cmapi.CertificatePrivateKey{
							RotationPolicy: "Always",
						},
						SecretName: "ncm-cert-tls",
					},
					Status: cmapi.CertificateStatus{
						Revision: func() *int {
							value := 1
							return &value
						}(),
					},
				},
				&v1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-cert-tls",
					},
					Data: map[string][]byte{
						"tls": []byte("random-bytes"),
					},
				},
				&v1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-cert-details",
					},
					Data: map[string][]byte{
						"cert-id": []byte("random-id"),
					},
				},
			},
			provisioner: gen.NewFakeProvisioner(
				gen.SetFakeProvisionerSign([]byte("ca"), []byte("tls"), "random-id")),
			expectedConditionStatus: cmmeta.ConditionTrue,
			expectedConditionReason: cmapi.CertificateRequestReasonIssued,
		},
		{
			name:           "not-reachable-api-during-renewal",
			namespacedName: types.NamespacedName{Namespace: "ncm-ns", Name: "cr"},
			issuerName:     types.NamespacedName{Namespace: "ncm-ns", Name: "ncm-issuer"},
			objects: []client.Object{
				func() *cmapi.CertificateRequest {
					cr := &cmapi.CertificateRequest{
						ObjectMeta: metav1.ObjectMeta{
							Namespace: "ncm-ns",
							Name:      "cr",
						},
						Spec: cmapi.CertificateRequestSpec{
							IssuerRef: cmmeta.IssuerReference{
								Name:  "ncm-issuer",
								Kind:  Issuer,
								Group: ncmv1.GroupVersion.Group,
							},
							Request: generateCSR(),
						},
						Status: cmapi.CertificateRequestStatus{
							Conditions: []cmapi.CertificateRequestCondition{
								{
									Type:   cmapi.CertificateRequestConditionApproved,
									Status: cmmeta.ConditionTrue,
								},
								{
									Type:   cmapi.CertificateRequestConditionReady,
									Status: cmmeta.ConditionUnknown,
								},
							},
						},
					}
					cr.Annotations = map[string]string{
						cmapi.CertificateNameKey: "ncm-cert",
					}
					return cr
				}(),
				&ncmv1.Issuer{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-issuer",
					},
					Spec: ncmv1.IssuerSpec{
						CAName: "ncmCA",
						Provisioner: &ncmv1.NCMProvisioner{
							MainAPI: "https://ncm-server.local:8081",
							AuthRef: &v1.SecretReference{
								Namespace: "ncm-ns",
								Name:      "ncm-auth-secret",
							},
							HealthCheckerInterval: metav1.Duration{Duration: time.Minute},
						},
					},
					Status: ncmv1.IssuerStatus{
						Conditions: []ncmv1.IssuerCondition{
							{
								Type:   ncmv1.IssuerConditionReady,
								Status: ncmv1.ConditionTrue,
							},
						},
					},
				},
				&v1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-auth-secret",
					},
					Data: map[string][]byte{
						"username":    []byte("ncm-user"),
						"usrPassword": []byte("ncm-user-password"),
					},
				},
				&cmapi.Certificate{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-cert",
					},
					Spec: cmapi.CertificateSpec{
						CommonName: "ncm-cert.local",
						IssuerRef: cmmeta.IssuerReference{
							Name:  "ncm-issuer",
							Kind:  Issuer,
							Group: ncmv1.GroupVersion.Group,
						},
						PrivateKey: &cmapi.CertificatePrivateKey{
							RotationPolicy: cmapi.RotationPolicyNever,
						},
						SecretName: "ncm-cert-tls",
					},
					Status: cmapi.CertificateStatus{
						Revision: func() *int {
							value := 1
							return &value
						}(),
					},
				},
				&v1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-cert-tls",
					},
					Data: map[string][]byte{
						"tls": []byte("random-bytes"),
					},
				},
				&v1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-cert-details",
					},
					Data: map[string][]byte{
						"cert-id": []byte("random-id"),
					},
				},
			},
			provisioner: gen.NewFakeProvisioner(
				gen.SetFakeProvisionerRenewError(errAPINotReachable),
				gen.SetFakeProvisionerPreventRenewal(false)),
			err: errAPINotReachable,
			expectedResult: ctrl.Result{
				RequeueAfter: APIErrorRequeueTime,
			},
			expectedConditionStatus: cmmeta.ConditionFalse,
			expectedConditionReason: cmapi.CertificateRequestReasonPending,
		},
		{
			name:           "issuer-success-renew",
			namespacedName: types.NamespacedName{Namespace: "ncm-ns", Name: "cr"},
			issuerName:     types.NamespacedName{Namespace: "ncm-ns", Name: "ncm-issuer"},
			objects: []client.Object{
				func() *cmapi.CertificateRequest {
					cr := &cmapi.CertificateRequest{
						ObjectMeta: metav1.ObjectMeta{
							Namespace: "ncm-ns",
							Name:      "cr",
						},
						Spec: cmapi.CertificateRequestSpec{
							IssuerRef: cmmeta.IssuerReference{
								Name:  "ncm-issuer",
								Kind:  Issuer,
								Group: ncmv1.GroupVersion.Group,
							},
							Request: generateCSR(),
						},
						Status: cmapi.CertificateRequestStatus{
							Conditions: []cmapi.CertificateRequestCondition{
								{
									Type:   cmapi.CertificateRequestConditionApproved,
									Status: cmmeta.ConditionTrue,
								},
								{
									Type:   cmapi.CertificateRequestConditionReady,
									Status: cmmeta.ConditionUnknown,
								},
							},
						},
					}
					cr.Annotations = map[string]string{
						cmapi.CertificateNameKey: "ncm-cert",
					}
					return cr
				}(),
				&ncmv1.Issuer{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-issuer",
					},
					Spec: ncmv1.IssuerSpec{
						CAName: "ncmCA",
						Provisioner: &ncmv1.NCMProvisioner{
							MainAPI: "https://ncm-server.local:8081",
							AuthRef: &v1.SecretReference{
								Namespace: "ncm-ns",
								Name:      "ncm-auth-secret",
							},
							HealthCheckerInterval: metav1.Duration{Duration: time.Minute},
						},
					},
					Status: ncmv1.IssuerStatus{
						Conditions: []ncmv1.IssuerCondition{
							{
								Type:   ncmv1.IssuerConditionReady,
								Status: ncmv1.ConditionTrue,
							},
						},
					},
				},
				&v1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-auth-secret",
					},
					Data: map[string][]byte{
						"username":    []byte("ncm-user"),
						"usrPassword": []byte("ncm-user-password"),
					},
				},
				&cmapi.Certificate{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-cert",
					},
					Spec: cmapi.CertificateSpec{
						CommonName: "ncm-cert.local",
						IssuerRef: cmmeta.IssuerReference{
							Name:  "ncm-issuer",
							Kind:  Issuer,
							Group: ncmv1.GroupVersion.Group,
						},
						PrivateKey: &cmapi.CertificatePrivateKey{
							RotationPolicy: cmapi.RotationPolicyNever,
						},
						SecretName: "ncm-cert-tls",
					},
					Status: cmapi.CertificateStatus{
						Revision: func() *int {
							value := 1
							return &value
						}(),
					},
				},
				&v1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-cert-tls",
					},
					Data: map[string][]byte{
						"tls": []byte("random-bytes"),
					},
				},
				&v1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-cert-details",
					},
					Data: map[string][]byte{
						"cert-id": []byte("random-id"),
					},
				},
			},
			provisioner: gen.NewFakeProvisioner(
				gen.SetFakeProvisionerRenew([]byte("ca"), []byte("tls"), "random-id"),
				gen.SetFakeProvisionerPreventRenewal(false)),
			expectedConditionStatus: cmmeta.ConditionTrue,
			expectedConditionReason: cmapi.CertificateRequestReasonIssued,
		},
		{
			// A rewritten cert-id must not fail the request. The controller drops the
			// renewal and enrols again, which can only produce a certificate for this
			// request.
			name:           "issuer-rejected-cert-id-falls-back-to-reenrollment",
			namespacedName: types.NamespacedName{Namespace: "ncm-ns", Name: "cr"},
			issuerName:     types.NamespacedName{Namespace: "ncm-ns", Name: "ncm-issuer"},
			objects: []client.Object{
				func() *cmapi.CertificateRequest {
					cr := &cmapi.CertificateRequest{
						ObjectMeta: metav1.ObjectMeta{
							Namespace: "ncm-ns",
							Name:      "cr",
						},
						Spec: cmapi.CertificateRequestSpec{
							IssuerRef: cmmeta.IssuerReference{
								Name:  "ncm-issuer",
								Kind:  Issuer,
								Group: ncmv1.GroupVersion.Group,
							},
							Request: generateCSR(),
						},
						Status: cmapi.CertificateRequestStatus{
							Conditions: []cmapi.CertificateRequestCondition{
								{
									Type:   cmapi.CertificateRequestConditionApproved,
									Status: cmmeta.ConditionTrue,
								},
								{
									Type:   cmapi.CertificateRequestConditionReady,
									Status: cmmeta.ConditionUnknown,
								},
							},
						},
					}
					cr.Annotations = map[string]string{
						cmapi.CertificateNameKey: "ncm-cert",
					}
					return cr
				}(),
				&ncmv1.Issuer{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-issuer",
					},
					Spec: ncmv1.IssuerSpec{
						CAName: "ncmCA",
						Provisioner: &ncmv1.NCMProvisioner{
							MainAPI: "https://ncm-server.local:8081",
							AuthRef: &v1.SecretReference{
								Namespace: "ncm-ns",
								Name:      "ncm-auth-secret",
							},
							HealthCheckerInterval: metav1.Duration{Duration: time.Minute},
						},
					},
					Status: ncmv1.IssuerStatus{
						Conditions: []ncmv1.IssuerCondition{
							{
								Type:   ncmv1.IssuerConditionReady,
								Status: ncmv1.ConditionTrue,
							},
						},
					},
				},
				&v1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-auth-secret",
					},
					Data: map[string][]byte{
						"username":    []byte("ncm-user"),
						"usrPassword": []byte("ncm-user-password"),
					},
				},
				&cmapi.Certificate{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-cert",
					},
					Spec: cmapi.CertificateSpec{
						CommonName: "ncm-cert.local",
						IssuerRef: cmmeta.IssuerReference{
							Name:  "ncm-issuer",
							Kind:  Issuer,
							Group: ncmv1.GroupVersion.Group,
						},
						PrivateKey: &cmapi.CertificatePrivateKey{
							RotationPolicy: cmapi.RotationPolicyNever,
						},
						SecretName: "ncm-cert-tls",
					},
					Status: cmapi.CertificateStatus{
						Revision: func() *int {
							value := 1
							return &value
						}(),
					},
				},
				&v1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-cert-tls",
					},
					Data: map[string][]byte{
						"tls": []byte("random-bytes"),
					},
				},
				&v1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-cert-details",
					},
					Data: map[string][]byte{
						"cert-id": []byte("https://ncm-server.local/certificates/F0R31GN"),
					},
				},
			},
			provisioner: gen.NewFakeProvisioner(
				gen.SetFakeProvisionerRenewError(provisioner.ErrCertIDMismatch),
				gen.SetFakeProvisionerSign([]byte("ca"), []byte("tls"), "fresh-id"),
				gen.SetFakeProvisionerPreventRenewal(false)),
			expectedConditionStatus: cmmeta.ConditionTrue,
			expectedConditionReason: cmapi.CertificateRequestReasonIssued,
		},
		{
			name:           "cluster-issuer-success-renew",
			namespacedName: types.NamespacedName{Namespace: "ncm-ns", Name: "cr"},
			issuerName:     types.NamespacedName{Namespace: "", Name: "ncm-cluster-issuer"},
			objects: []client.Object{
				func() *cmapi.CertificateRequest {
					cr := &cmapi.CertificateRequest{
						ObjectMeta: metav1.ObjectMeta{
							Namespace: "ncm-ns",
							Name:      "cr",
						},
						Spec: cmapi.CertificateRequestSpec{
							IssuerRef: cmmeta.IssuerReference{
								Name:  "ncm-cluster-issuer",
								Kind:  ClusterIssuer,
								Group: ncmv1.GroupVersion.Group,
							},
							Request: generateCSR(),
						},
						Status: cmapi.CertificateRequestStatus{
							Conditions: []cmapi.CertificateRequestCondition{
								{
									Type:   cmapi.CertificateRequestConditionApproved,
									Status: cmmeta.ConditionTrue,
								},
								{
									Type:   cmapi.CertificateRequestConditionReady,
									Status: cmmeta.ConditionUnknown,
								},
							},
						},
					}
					cr.Annotations = map[string]string{
						cmapi.CertificateNameKey: "ncm-cert",
					}
					return cr
				}(),
				&ncmv1.ClusterIssuer{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "",
						Name:      "ncm-cluster-issuer",
					},
					Spec: ncmv1.IssuerSpec{
						CAName: "ncmCA",
						Provisioner: &ncmv1.NCMProvisioner{
							MainAPI: "https://ncm-server.local:8081",
							AuthRef: &v1.SecretReference{
								Namespace: metav1.NamespaceDefault,
								Name:      "ncm-auth-secret",
							},
							HealthCheckerInterval: metav1.Duration{Duration: time.Minute},
						},
					},
					Status: ncmv1.IssuerStatus{
						Conditions: []ncmv1.IssuerCondition{
							{
								Type:   ncmv1.IssuerConditionReady,
								Status: ncmv1.ConditionTrue,
							},
						},
					},
				},
				&v1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: metav1.NamespaceDefault,
						Name:      "ncm-auth-secret",
					},
					Data: map[string][]byte{
						"username":    []byte("ncm-user"),
						"usrPassword": []byte("ncm-user-password"),
					},
				},
				&cmapi.Certificate{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-cert",
					},
					Spec: cmapi.CertificateSpec{
						CommonName: "ncm-cert.local",
						IssuerRef: cmmeta.IssuerReference{
							Name:  "ncm-issuer",
							Kind:  ClusterIssuer,
							Group: ncmv1.GroupVersion.Group,
						},
						PrivateKey: &cmapi.CertificatePrivateKey{
							RotationPolicy: cmapi.RotationPolicyNever,
						},
						SecretName: "ncm-cert-tls",
					},
					Status: cmapi.CertificateStatus{
						Revision: func() *int {
							value := 1
							return &value
						}(),
					},
				},
				&v1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-cert-tls",
					},
					Data: map[string][]byte{
						"tls": []byte("random-bytes"),
					},
				},
				&v1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ncm-ns",
						Name:      "ncm-cert-details",
					},
					Data: map[string][]byte{
						"cert-id": []byte("random-id"),
					},
				},
			},
			provisioner: gen.NewFakeProvisioner(
				gen.SetFakeProvisionerRenew([]byte("ca"), []byte("tls"), "random-id"),
				gen.SetFakeProvisionerPreventRenewal(false)),
			expectedConditionStatus: cmmeta.ConditionTrue,
			expectedConditionReason: cmapi.CertificateRequestReasonIssued,
		},
	}

	for _, tc := range testCases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			run(t, tc)
		})
	}
}

// TestCertificateRequestPendingCSRPersistence verifies that a pending CSR
// survives across reconciles: its href and check counter are persisted in the
// <cert>-details secret and rehydrated into the provisioner so a controller
// restart or leader change does not resend the CSR to NCM.
func TestCertificateRequestPendingCSRPersistence(t *testing.T) {
	scheme := runtime.NewScheme()
	require.NoError(t, ncmv1.AddToScheme(scheme))
	require.NoError(t, cmapi.AddToScheme(scheme))
	require.NoError(t, v1.AddToScheme(scheme))

	namespacedName := types.NamespacedName{Namespace: "ncm-ns", Name: "cr"}
	issuerName := types.NamespacedName{Namespace: "ncm-ns", Name: "ncm-issuer"}
	detailsName := types.NamespacedName{Namespace: "ncm-ns", Name: "ncm-cert-details"}

	generateCSR := func() []byte {
		keyBytes, _ := rsa.GenerateKey(rand.Reader, 2048)
		template := &x509.CertificateRequest{
			Subject:            pkix.Name{CommonName: "ncm-cert.local"},
			SignatureAlgorithm: x509.SHA256WithRSA,
		}
		csrBytes, _ := x509.CreateCertificateRequest(rand.Reader, template, keyBytes)
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrBytes})
	}

	baseObjects := func() []client.Object {
		cr := &cmapi.CertificateRequest{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:   "ncm-ns",
				Name:        "cr",
				Annotations: map[string]string{cmapi.CertificateNameKey: "ncm-cert"},
			},
			Spec: cmapi.CertificateRequestSpec{
				IssuerRef: cmmeta.IssuerReference{Name: "ncm-issuer", Kind: Issuer, Group: ncmv1.GroupVersion.Group},
				Request:   generateCSR(),
			},
			Status: cmapi.CertificateRequestStatus{
				Conditions: []cmapi.CertificateRequestCondition{
					{Type: cmapi.CertificateRequestConditionApproved, Status: cmmeta.ConditionTrue},
					{Type: cmapi.CertificateRequestConditionReady, Status: cmmeta.ConditionUnknown},
				},
			},
		}
		issuer := &ncmv1.Issuer{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ncm-ns", Name: "ncm-issuer"},
			Spec: ncmv1.IssuerSpec{
				CAName: "ncmCA",
				Provisioner: &ncmv1.NCMProvisioner{
					MainAPI:               "https://ncm-server.local:8081",
					AuthRef:               &v1.SecretReference{Namespace: "ncm-ns", Name: "ncm-auth-secret"},
					HealthCheckerInterval: metav1.Duration{Duration: time.Minute},
				},
			},
			Status: ncmv1.IssuerStatus{
				Conditions: []ncmv1.IssuerCondition{{Type: ncmv1.IssuerConditionReady, Status: ncmv1.ConditionTrue}},
			},
		}
		authSecret := &v1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ncm-ns", Name: "ncm-auth-secret"},
			Data:       map[string][]byte{"username": []byte("ncm-user"), "usrPassword": []byte("ncm-user-password")},
		}
		crt := &cmapi.Certificate{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ncm-ns", Name: "ncm-cert"},
			Spec: cmapi.CertificateSpec{
				CommonName: "ncm-cert.local",
				IssuerRef:  cmmeta.IssuerReference{Name: "ncm-issuer", Kind: Issuer, Group: ncmv1.GroupVersion.Group},
				SecretName: "ncm-cert-tls",
			},
		}
		return []client.Object{cr, issuer, authSecret, crt}
	}

	// The controller-runtime fake client does not run the apiserver StringData to
	// Data conversion, so read both when asserting persisted values.
	readKey := func(s *v1.Secret, key string) string {
		if v, ok := s.Data[key]; ok && len(v) > 0 {
			return string(v)
		}
		return s.StringData[key]
	}

	newController := func(fakeClient client.Client, pm *provisioner.ProvisionersMap) *CertificateRequestReconciler {
		return &CertificateRequestReconciler{
			Client:       fakeClient,
			Scheme:       scheme,
			Clock:        clock.RealClock{},
			Recorder:     record.NewFakeRecorder(10),
			Provisioners: pm,
			Log:          testr.New(t),
		}
	}

	t.Run("persists pending CSR state in details secret", func(t *testing.T) {
		pendingHref := "https://ncm-server.local:8081/v1/requests/42"
		fp := gen.NewFakeProvisioner(
			gen.SetFakeProvisionerSignError(provisioner.ErrCSRNotAccepted),
			gen.SetFakeProvisionerPendingCSR(pendingHref, 7),
		)
		pm := provisioner.NewProvisionersMap()
		pm.AddOrReplace(issuerName, fp)

		fakeClient := fake.NewClientBuilder().
			WithScheme(scheme).
			WithObjects(baseObjects()...).
			WithStatusSubresource(&cmapi.CertificateRequest{}).
			Build()

		result, err := newController(fakeClient, pm).Reconcile(context.TODO(), reconcile.Request{NamespacedName: namespacedName})
		require.NoError(t, err)
		require.Equal(t, CSRRequeueTime, result.RequeueAfter)

		details := &v1.Secret{}
		require.NoError(t, fakeClient.Get(context.TODO(), detailsName, details))
		require.Equal(t, pendingHref, readKey(details, pendingCSRHrefKey))
		require.Equal(t, "7", readKey(details, pendingCSRCheckedKey))
		require.NotEmpty(t, readKey(details, pendingCSRLastCheckedAtKey))
	})

	t.Run("rehydrates pending CSR from details secret", func(t *testing.T) {
		seededHref := "https://ncm-server.local:8081/v1/requests/99"
		var gotHref string
		var gotChecked int
		var loadCalled bool
		fp := gen.NewFakeProvisioner(gen.SetFakeProvisionerSignError(provisioner.ErrCSRNotAccepted))
		fp.LoadPendingCSRFn = func(_, _, href string, checked int) {
			loadCalled = true
			gotHref = href
			gotChecked = checked
		}
		fp.GetPendingCSRFn = func(_, _ string) (string, int, bool) {
			return seededHref, gotChecked, true
		}
		pm := provisioner.NewProvisionersMap()
		pm.AddOrReplace(issuerName, fp)

		objects := append(baseObjects(), &v1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ncm-ns", Name: "ncm-cert-details"},
			Data: map[string][]byte{
				pendingCSRHrefKey:    []byte(seededHref),
				pendingCSRCheckedKey: []byte("3"),
			},
		})

		fakeClient := fake.NewClientBuilder().
			WithScheme(scheme).
			WithObjects(objects...).
			WithStatusSubresource(&cmapi.CertificateRequest{}).
			Build()

		_, err := newController(fakeClient, pm).Reconcile(context.TODO(), reconcile.Request{NamespacedName: namespacedName})
		require.NoError(t, err)
		require.True(t, loadCalled, "expected LoadPendingCSR to rehydrate persisted state")
		require.Equal(t, seededHref, gotHref)
		require.Equal(t, 3, gotChecked)
	})
}

// GHSA-wmmx-h3vf-9jxj: a pending CSR href planted in the details secret must not complete the request with another certificate.
func TestCertificateRequestRejectsForeignPendingCSR(t *testing.T) {
	scheme := runtime.NewScheme()
	require.NoError(t, ncmv1.AddToScheme(scheme))
	require.NoError(t, cmapi.AddToScheme(scheme))
	require.NoError(t, v1.AddToScheme(scheme))

	const (
		victimHref = "https://ncm-server.local/v1/requests/V1CT1M"
		ownHref    = "https://ncm-server.local/v1/requests/0WN"
	)

	newKey := func() *rsa.PrivateKey {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		return key
	}
	newCertPEM := func(key *rsa.PrivateKey, commonName string) []byte {
		template := &x509.Certificate{
			SerialNumber: big.NewInt(1),
			Subject:      pkix.Name{CommonName: commonName},
			DNSNames:     []string{commonName},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
		}
		der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
		require.NoError(t, err)
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}

	requesterKey := newKey()
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "tenant-a.local"},
		DNSNames: []string{"tenant-a.local"},
	}, requesterKey)
	require.NoError(t, err)
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})

	caPEM := newCertPEM(newKey(), "ncm-ca")
	victimPEM := newCertPEM(newKey(), "tenant-b.local")
	ownPEM := newCertPEM(requesterKey, "tenant-a.local")

	ownAccepted := false
	sentCSRs := 0
	fakeNCM := gen.NewFakeClient()
	fakeNCM.GetCAsFn = func() (*ncmapi.CAsResponse, error) {
		return &ncmapi.CAsResponse{CAList: []ncmapi.CAResponse{{
			Href:         "https://ncm-server.local/v1/cas/ca",
			Name:         "ncmCA",
			Status:       "active",
			Certificates: map[string]string{"active": "https://ncm-server.local/v1/certificates/ca"},
		}}}, nil
	}
	fakeNCM.DownloadCertificateFn = func(string) (*ncmapi.CertificateDownloadResponse, error) {
		return &ncmapi.CertificateDownloadResponse{IssuerCA: "https://ncm-server.local/v1/cas/ca"}, nil
	}
	fakeNCM.DownloadCertificateInPEMFn = func(path string) ([]byte, error) {
		switch path {
		case "/v1/certificates/V1CT1M":
			return victimPEM, nil
		case "/v1/certificates/0WN":
			return ownPEM, nil
		default:
			return caPEM, nil
		}
	}
	fakeNCM.SendCSRFn = func() (*ncmapi.CSRResponse, error) {
		sentCSRs++
		return &ncmapi.CSRResponse{Href: ownHref}, nil
	}
	fakeNCM.CheckCSRStatusFn = func(path string) (*ncmapi.CSRStatusResponse, error) {
		switch {
		case path == "/v1/requests/V1CT1M":
			return &ncmapi.CSRStatusResponse{Status: provisioner.CSRStatusAccepted, Certificate: "https://ncm-server.local/v1/certificates/V1CT1M"}, nil
		case path == "/v1/requests/0WN" && ownAccepted:
			return &ncmapi.CSRStatusResponse{Status: provisioner.CSRStatusAccepted, Certificate: "https://ncm-server.local/v1/certificates/0WN"}, nil
		case path == "/v1/requests/0WN":
			return &ncmapi.CSRStatusResponse{Status: provisioner.CSRStatusPending}, nil
		default:
			return nil, errors.New("unexpected CSR status path " + path)
		}
	}

	p, err := provisioner.NewProvisioner(&cfg.NCMConfig{
		MainAPI:               "https://ncm-server.local",
		Username:              "ncm-user",
		Password:              "ncm-user-password",
		CAName:                "ncmCA",
		HTTPClientTimeout:     time.Second,
		HealthCheckerInterval: time.Hour,
	}, testr.New(t))
	require.NoError(t, err)
	p.NCMClient.StopHealthChecker()
	p.NCMClient = fakeNCM

	issuerName := types.NamespacedName{Namespace: "tenant-a", Name: "ncm-issuer"}
	crName := types.NamespacedName{Namespace: "tenant-a", Name: "cr"}
	detailsName := types.NamespacedName{Namespace: "tenant-a", Name: "tenant-cert-details"}

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(
			&cmapi.CertificateRequest{
				ObjectMeta: metav1.ObjectMeta{
					Namespace:   "tenant-a",
					Name:        "cr",
					Annotations: map[string]string{cmapi.CertificateNameKey: "tenant-cert"},
				},
				Spec: cmapi.CertificateRequestSpec{
					IssuerRef: cmmeta.IssuerReference{Name: "ncm-issuer", Kind: Issuer, Group: ncmv1.GroupVersion.Group},
					Request:   csrPEM,
				},
				Status: cmapi.CertificateRequestStatus{
					Conditions: []cmapi.CertificateRequestCondition{
						{Type: cmapi.CertificateRequestConditionApproved, Status: cmmeta.ConditionTrue},
					},
				},
			},
			&ncmv1.Issuer{
				ObjectMeta: metav1.ObjectMeta{Namespace: "tenant-a", Name: "ncm-issuer"},
				Status: ncmv1.IssuerStatus{
					Conditions: []ncmv1.IssuerCondition{{Type: ncmv1.IssuerConditionReady, Status: ncmv1.ConditionTrue}},
				},
			},
			&cmapi.Certificate{
				ObjectMeta: metav1.ObjectMeta{Namespace: "tenant-a", Name: "tenant-cert"},
				Spec:       cmapi.CertificateSpec{SecretName: "tenant-cert-tls"},
			},
			// Written by the requester before the first reconcile, pointing at another tenant's CSR.
			&v1.Secret{
				ObjectMeta: metav1.ObjectMeta{Namespace: "tenant-a", Name: "tenant-cert-details"},
				Data:       map[string][]byte{pendingCSRHrefKey: []byte(victimHref)},
			},
		).
		WithStatusSubresource(&cmapi.CertificateRequest{}).
		Build()

	pm := provisioner.NewProvisionersMap()
	pm.AddOrReplace(issuerName, p)
	defer pm.Delete(issuerName)
	recorder := record.NewFakeRecorder(10)
	controller := &CertificateRequestReconciler{
		Client:       fakeClient,
		Scheme:       scheme,
		Clock:        clock.RealClock{},
		Recorder:     recorder,
		Provisioners: pm,
		Log:          testr.New(t),
	}

	_, err = controller.Reconcile(context.TODO(), reconcile.Request{NamespacedName: crName})
	require.NoError(t, err)

	got := &cmapi.CertificateRequest{}
	require.NoError(t, fakeClient.Get(context.TODO(), crName, got))
	require.Empty(t, got.Status.Certificate, "the other tenant's certificate must not be returned")
	require.True(t, apiutil.CertificateRequestHasCondition(got, cmapi.CertificateRequestCondition{
		Type:   cmapi.CertificateRequestConditionReady,
		Status: cmmeta.ConditionFalse,
		Reason: cmapi.CertificateRequestReasonPending,
	}))
	require.Equal(t, 1, sentCSRs, "a new CSR for this request should replace the rejected one")

	var events []string
	for len(recorder.Events) > 0 {
		events = append(events, <-recorder.Events)
	}
	require.Contains(t, strings.Join(events, "\n"), "PendingCSRRejected")

	// The fake client keeps StringData as written, so read it as well as Data.
	details := &v1.Secret{}
	require.NoError(t, fakeClient.Get(context.TODO(), detailsName, details))
	storedHref := details.StringData[pendingCSRHrefKey]
	if storedHref == "" {
		storedHref = string(details.Data[pendingCSRHrefKey])
	}
	require.Equal(t, ownHref, storedHref)

	ownAccepted = true
	_, err = controller.Reconcile(context.TODO(), reconcile.Request{NamespacedName: crName})
	require.NoError(t, err)

	require.NoError(t, fakeClient.Get(context.TODO(), crName, got))
	require.Equal(t, string(ownPEM), string(got.Status.Certificate))
	require.Equal(t, 1, sentCSRs)
}
