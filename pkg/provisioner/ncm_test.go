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

package provisioner

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"

	cmapi "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	"github.com/go-logr/logr/testr"
	"github.com/nokia-steward/ncm-issuer/pkg/cfg"
	"github.com/nokia-steward/ncm-issuer/pkg/ncmapi"
	"github.com/nokia-steward/ncm-issuer/test/unit/gen"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

var (
	crt1 = ncmapi.CAResponse{
		Href:   "https://ncm-server.local/cas/Mn012Se",
		Name:   "ncmCA",
		Status: "active",
		Certificates: map[string]string{
			"active": "https://ncm-servver-local/certificate/Mn012Se",
		},
	}

	crt2 = ncmapi.CAResponse{
		Href:   "https://ncm-server.local/cas/eS210nM",
		Name:   "ncmCA2",
		Status: "active",
		Certificates: map[string]string{
			"active": "https://ncm-servver-local/certificate/eS210nM",
		},
	}

	crt3 = ncmapi.CAResponse{
		Href:         "https://ncm-server.local/cas/efG312Ed",
		Name:         "ncmCA3",
		Status:       "expired",
		Certificates: map[string]string{},
	}

	CAsResponse = &ncmapi.CAsResponse{
		TotalCount: 3,
		Href:       "https://ncm-server.local/cas",
		CAList:     []ncmapi.CAResponse{crt1, crt2, crt3},
	}

	// Renewal compares the CSR against the certificate the cert-id points to, so these
	// fixtures have to be real X.509 material.
	renewedCertID = "https://ncm-server.local/certificates/L34FC3RT"

	// A genuine renewal keeps the private key, so the CSR and the certificate being
	// renewed share one key pair.
	renewalKey     = mustGenerateKey()
	csrPEM         = mustEncodeCSR(renewalKey, "ncm-cert.local")
	matchingCrtPEM = mustEncodeCert(renewalKey, "ncm-cert.local")

	// Same identity as the CSR but a different key pair. This is a rewritten cert-id
	// that copies the subject and SANs of somebody else's certificate.
	sameIdentityOtherKeyCrtPEM = mustEncodeCert(mustGenerateKey(), "ncm-cert.local")

	foreignCrtPEM = mustEncodeCert(mustGenerateKey(), "other-tenant.local")

	cr = cmapi.CertificateRequest{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "ncm-ns",
		},
		Spec: cmapi.CertificateRequestSpec{
			Request: csrPEM,
		},
	}

	errFailedGetCAs = errors.New("failed to get CAs")
)

// mustGenerateKey builds an ECDSA key pair for test fixtures.
func mustGenerateKey() *ecdsa.PrivateKey {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	return key
}

// mustEncodeCSR builds a PEM encoded CSR for the given key and identity.
func mustEncodeCSR(key *ecdsa.PrivateKey, commonName string) []byte {
	csrBytes, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: commonName},
		DNSNames: []string{commonName},
	}, key)
	if err != nil {
		panic(err)
	}

	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrBytes})
}

// mustEncodeCert builds a PEM encoded self-signed certificate for the given key and identity.
func mustEncodeCert(key *ecdsa.PrivateKey, commonName string) []byte {
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: commonName},
		DNSNames:     []string{commonName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}

	certBytes, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		panic(err)
	}

	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certBytes})
}

func TestFindCA(t *testing.T) {
	type testCase struct {
		name        string
		CAID        string
		CAName      string
		CAsResponse *ncmapi.CAsResponse
		isFindable  bool
		expectedCA  *ncmapi.CAResponse
	}

	run := func(t *testing.T, tc testCase) {
		_, found := findCA(tc.CAsResponse, tc.CAID, tc.CAName)

		if tc.isFindable != found {
			t.Fatalf("%s failed; expected (not) to find CA certificate; got %t; want %t", tc.name, found, tc.isFindable)
		}
	}

	testCases := []testCase{
		{
			name:        "cas-name-success",
			CAID:        "",
			CAName:      "ncmCA2",
			CAsResponse: CAsResponse,
			isFindable:  true,
			expectedCA:  &crt2,
		},
		{
			name:        "cas-href-success",
			CAID:        "Mn012Se",
			CAName:      "",
			CAsResponse: CAsResponse,
			isFindable:  true,
			expectedCA:  &crt1,
		},
		{
			name:        "cas-name-case-sensitive",
			CAID:        "",
			CAName:      "NCMca2",
			CAsResponse: CAsResponse,
			isFindable:  false,
			expectedCA:  &ncmapi.CAResponse{},
		},
		{
			name:        "cas-href-case-sensitive",
			CAID:        "mN012sE",
			CAName:      "",
			CAsResponse: CAsResponse,
			isFindable:  false,
			expectedCA:  &ncmapi.CAResponse{},
		},
		{
			name:        "found-ca-not-active",
			CAID:        "efG312Ed",
			CAName:      "ncmCA3",
			CAsResponse: CAsResponse,
			isFindable:  false,
			expectedCA:  &ncmapi.CAResponse{},
		},
		{
			name:        "empty-cas-name-and-href",
			CAID:        "",
			CAName:      "",
			CAsResponse: CAsResponse,
			isFindable:  false,
			expectedCA:  &ncmapi.CAResponse{},
		},
	}

	for _, tc := range testCases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			run(t, tc)
		})
	}
}

func TestGetChainAndWantedCA(t *testing.T) {
	type testCase struct {
		name          string
		fakeClient    ncmapi.ExternalClient
		err           error
		expectedChain []byte
		expectedCA    []byte
	}

	run := func(t *testing.T, tc testCase) {
		p := &Provisioner{
			NCMConfig: &cfg.NCMConfig{
				HTTPClientTimeout:     10 * time.Second,
				HealthCheckerInterval: time.Minute,
			},
			NCMClient: tc.fakeClient,
			pendingCSRs: &PendingCSRsMap{
				pendingCSRs: map[string]*PendingCSR{},
				mu:          sync.RWMutex{},
			},
			log: testr.New(t),
		}

		chain, ca, err := p.getChainAndWantedCA(&crt1)

		if tc.err != nil && err != nil && !strings.Contains(err.Error(), tc.err.Error()) {
			t.Errorf("%s failed; expected error containing %s; want %s", tc.name, err.Error(), tc.err.Error())
		}

		if string(tc.expectedCA) != string(ca) {
			t.Fatalf("%s failed; got %s; want %s", tc.name, string(ca), string(tc.expectedCA))
		}

		if string(tc.expectedChain) != string(chain) {
			t.Fatalf("%s failed; got %s; want %s", tc.name, string(chain), string(tc.expectedChain))
		}
	}

	// depthLimitFakeClient models an NCM API that never returns a root CA and hands
	// back a brand-new issuer on every hop, so the chain grows without repeating a
	// href and must be stopped by the depth cap rather than the cycle detector.
	depthCounter := 0
	depthLimitFakeClient := &gen.FakeClient{
		DownloadCertificateFn: func(string) (*ncmapi.CertificateDownloadResponse, error) {
			depthCounter++
			return &ncmapi.CertificateDownloadResponse{
				IssuerCA: fmt.Sprintf("https://ncm-server.local/cas/depth-%d", depthCounter),
				Status:   "active",
			}, nil
		},
		DownloadCertificateInPEMFn: func(string) ([]byte, error) {
			return []byte("-----BEGIN CERTIFICATE-----\nDepthChain...\n-----END CERTIFICATE-----\n"), nil
		},
		GetCAFn: func(path string) (*ncmapi.CAResponse, error) {
			id := path[strings.LastIndex(path, "/")+1:]
			return &ncmapi.CAResponse{
				Href: fmt.Sprintf("https://ncm-server.local/cas/%s", id),
				Certificates: map[string]string{
					"active": fmt.Sprintf("https://ncm-server.local/certificate/%s", id),
				},
			}, nil
		},
	}

	testCases := []testCase{
		{
			name: "get-chain-and-ca-success",
			fakeClient: gen.NewFakeClient(
				gen.NoErrorFakeClientGetCA(),
				gen.NoErrorFakeClientDownloadCertificate(),
				gen.NoErrorFakeClientDownloadCertificateInPEM()),
			err:           nil,
			expectedChain: []byte(""),
			expectedCA:    []byte("-----BEGIN CERTIFICATE-----\nMn012Se...\n-----END CERTIFICATE-----\n"),
		},
		{
			name: "cannot-download-certificate",
			fakeClient: gen.NewFakeClient(
				gen.NoErrorFakeClientGetCA(),
				gen.SetFakeClientDownloadCertificateError(errors.New("failed to download CA certificate"))),
			err:           errors.New("failed to download CA certificate"),
			expectedChain: []byte(""),
			expectedCA:    []byte(""),
		},
		{
			name: "cannot-download-certificate-in-pem",
			fakeClient: gen.NewFakeClient(
				gen.NoErrorFakeClientGetCA(),
				gen.NoErrorFakeClientDownloadCertificate(),
				gen.SetFakeClientDownloadCertificateInPEMError(errors.New("failed to download CA certificate in PEM")),
			),
			err:           errors.New("failed to download CA certificate in PEM"),
			expectedChain: []byte(""),
			expectedCA:    []byte(""),
		},
		{
			// CA chain that loops back on itself (crt1 issued by crt2,
			// crt2 issued by crt1) must be rejected by the cycle detector instead of
			// looping forever.
			name: "ca-chain-cycle-is-detected",
			fakeClient: &gen.FakeClient{
				DownloadCertificateFn: func(path string) (*ncmapi.CertificateDownloadResponse, error) {
					if strings.Contains(path, "Mn012Se") {
						return &ncmapi.CertificateDownloadResponse{IssuerCA: crt2.Href, Status: "active"}, nil
					}
					return &ncmapi.CertificateDownloadResponse{IssuerCA: crt1.Href, Status: "active"}, nil
				},
				DownloadCertificateInPEMFn: func(string) ([]byte, error) {
					return []byte("-----BEGIN CERTIFICATE-----\nCycleChain...\n-----END CERTIFICATE-----\n"), nil
				},
				GetCAFn: func(path string) (*ncmapi.CAResponse, error) {
					if strings.Contains(path, "eS210nM") {
						return &crt2, nil
					}
					return &crt1, nil
				},
			},
			err:           errors.New("detected a cycle in the CA chain"),
			expectedChain: []byte(""),
			expectedCA:    []byte(""),
		},
		{
			// Chain that never reaches a root and never repeats a href
			// must be stopped by the maximum depth guard.
			name:          "ca-chain-depth-limit-is-enforced",
			fakeClient:    depthLimitFakeClient,
			err:           errors.New("exceeded the maximum allowed depth"),
			expectedChain: []byte(""),
			expectedCA:    []byte(""),
		},
	}

	for _, tc := range testCases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			run(t, tc)
		})
	}
}

func TestPreparingCAAndTLS(t *testing.T) {
	type testCase struct {
		name        string
		config      *cfg.NCMConfig
		expectedCA  []byte
		expectedTLS []byte
	}

	rootCA := []byte("-----BEGIN CERTIFICATE-----\nR00TC4...\n-----END CERTIFICATE-----\n")
	interCA := []byte("-----BEGIN CERTIFICATE-----\n1NT3RC4...\n-----END CERTIFICATE-----\n")
	signingCA := []byte("-----BEGIN CERTIFICATE-----\n1SSU1NGC4...\n-----END CERTIFICATE-----\n")
	leafCert := []byte("-----BEGIN CERTIFICATE-----\nL34FC4RT...\n-----END CERTIFICATE-----\n")
	run := func(t *testing.T, tc testCase) {
		p, _ := NewProvisioner(tc.config, testr.New(t))
		ca, tls := p.prepareCAAndTLS(rootCA, leafCert, func() []byte {
			if tc.config.LittleEndian {
				return append(interCA, signingCA...)
			}
			return append(signingCA, interCA...)
		}())

		if string(tc.expectedCA) != string(ca) {
			t.Errorf("%s failed; got %s; want %s", tc.name, string(ca), string(tc.expectedCA))
		}

		if string(tc.expectedTLS) != string(tls) {
			t.Errorf("%s failed; got %s; want %s", tc.name, string(tls), string(tc.expectedTLS))
		}
	}

	testCases := []testCase{
		{
			name: "all-manipulation-data-set-to-false",
			config: &cfg.NCMConfig{
				HTTPClientTimeout:     10 * time.Second,
				HealthCheckerInterval: time.Minute,
			},
			expectedCA:  rootCA,
			expectedTLS: append(leafCert, append(signingCA, interCA...)...),
		},
		{
			name: "littleendian-set-to-true",
			config: &cfg.NCMConfig{
				HTTPClientTimeout:     10 * time.Second,
				HealthCheckerInterval: time.Minute,
				LittleEndian:          true,
			},
			expectedCA:  rootCA,
			expectedTLS: append(interCA, append(signingCA, leafCert...)...),
		},
		{
			name: "chaininsigner-set-to-true",
			config: &cfg.NCMConfig{
				HTTPClientTimeout:     10 * time.Second,
				HealthCheckerInterval: time.Minute,
				ChainInSigner:         true,
			},
			expectedCA:  append(signingCA, append(interCA, rootCA...)...),
			expectedTLS: append(leafCert, append(signingCA, interCA...)...),
		},
		{
			name: "littleendian-and-chaininsigner-set-to-true",
			config: &cfg.NCMConfig{
				HTTPClientTimeout:     10 * time.Second,
				HealthCheckerInterval: time.Minute,
				LittleEndian:          true,
				ChainInSigner:         true,
			},
			expectedCA:  append(rootCA, append(interCA, signingCA...)...),
			expectedTLS: append(interCA, append(signingCA, leafCert...)...),
		},
		{
			name: "onlyeecert-set-to-true",
			config: &cfg.NCMConfig{
				HTTPClientTimeout:     10 * time.Second,
				HealthCheckerInterval: time.Minute,
				OnlyEECert:            true,
			},
			expectedCA:  rootCA,
			expectedTLS: leafCert,
		},
		{
			name: "chaininsigner-and-onlyeecert-set-to-true",
			config: &cfg.NCMConfig{
				HTTPClientTimeout:     10 * time.Second,
				HealthCheckerInterval: time.Minute,
				ChainInSigner:         true,
				OnlyEECert:            true,
			},
			expectedCA:  append(signingCA, append(interCA, rootCA...)...),
			expectedTLS: leafCert,
		},
	}

	for _, tc := range testCases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			run(t, tc)
		})
	}
}

func TestSign(t *testing.T) {
	type testCase struct {
		name        string
		cr          *cmapi.CertificateRequest
		p           *Provisioner
		err         error
		expectedCA  []byte
		expectedTLS []byte
	}

	run := func(t *testing.T, tc testCase) {
		ca, tls, _, err := tc.p.Sign(tc.cr)

		if tc.err != nil && err != nil && !strings.Contains(err.Error(), tc.err.Error()) {
			t.Errorf("%s failed; expected error containing %s; got %s", tc.name, tc.err.Error(), err.Error())
		}

		if string(tc.expectedCA) != string(ca) {
			t.Fatalf("%s failed; got %s; want %s", tc.name, string(ca), string(tc.expectedCA))
		}

		if string(tc.expectedTLS) != string(tls) {
			t.Fatalf("%s failed; got %s; want %s", tc.name, string(tls), string(tc.expectedTLS))
		}
	}

	cr.Annotations = map[string]string{
		cmapi.CertificateNameKey: "ncm-certificate",
	}

	testCases := []testCase{
		{
			name: "failed-get-cas",
			cr:   &cr,
			p: &Provisioner{
				NCMConfig: &cfg.NCMConfig{
					HTTPClientTimeout:     10 * time.Second,
					HealthCheckerInterval: time.Minute,
					CAID:                  "Mn012Se",
				},
				NCMClient: gen.NewFakeClient(
					gen.SetFakeClientGetCAsError(errFailedGetCAs)),
				pendingCSRs: &PendingCSRsMap{
					pendingCSRs: map[string]*PendingCSR{},
					mu:          sync.RWMutex{},
				},
				log: testr.New(t),
			},
			err:         errFailedGetCAs,
			expectedCA:  []byte(""),
			expectedTLS: []byte(""),
		},
		{
			name: "failed-find-ca",
			cr:   &cr,
			p: &Provisioner{
				NCMConfig: &cfg.NCMConfig{
					HTTPClientTimeout:     10 * time.Second,
					HealthCheckerInterval: time.Minute,
					CAID:                  "eFgEf12",
				},
				NCMClient: gen.NewFakeClient(
					gen.SetFakeClientGetCAs(CAsResponse),
					gen.NoErrorFakeClientGetCA(),
					gen.NoErrorFakeClientDownloadCertificate(),
					gen.NoErrorFakeClientDownloadCertificateInPEM()),
				pendingCSRs: &PendingCSRsMap{
					pendingCSRs: map[string]*PendingCSR{},
					mu:          sync.RWMutex{},
				},
				log: testr.New(t),
			},
			err:         errors.New("has not been found"),
			expectedCA:  []byte(""),
			expectedTLS: []byte(""),
		},
		{
			name: "failed-send-csr",
			cr:   &cr,
			p: &Provisioner{
				NCMConfig: &cfg.NCMConfig{
					HTTPClientTimeout:     10 * time.Second,
					HealthCheckerInterval: time.Minute,
					CAID:                  "Mn012Se",
				},
				NCMClient: gen.NewFakeClient(
					gen.SetFakeClientGetCAs(CAsResponse),
					gen.NoErrorFakeClientGetCA(),
					gen.SetFakeClientSendCSRError(errors.New("cannot established connection")),
					gen.NoErrorFakeClientDownloadCertificate(),
					gen.NoErrorFakeClientDownloadCertificateInPEM()),
				pendingCSRs: &PendingCSRsMap{
					pendingCSRs: map[string]*PendingCSR{},
					mu:          sync.RWMutex{},
				},
				log: testr.New(t),
			},
			err:         errors.New("failed to send CSR"),
			expectedCA:  []byte(""),
			expectedTLS: []byte(""),
		},
		{
			name: "failed-check-csr-status",
			cr:   &cr,
			p: &Provisioner{
				NCMConfig: &cfg.NCMConfig{
					HTTPClientTimeout:     10 * time.Second,
					HealthCheckerInterval: time.Minute,
					CAID:                  "Mn012Se",
				},
				NCMClient: gen.NewFakeClient(
					gen.SetFakeClientGetCAs(CAsResponse),
					gen.NoErrorFakeClientGetCA(),
					gen.NoErrorFakeClientSendCSR(),
					gen.NoErrorFakeClientDownloadCertificate(),
					gen.NoErrorFakeClientDownloadCertificateInPEM(),
					gen.SetFakeClientCSRStatusError(errors.New("cannot established connection"))),
				pendingCSRs: &PendingCSRsMap{
					pendingCSRs: map[string]*PendingCSR{},
					mu:          sync.RWMutex{},
				},
				log: testr.New(t),
			},
			err:         errors.New("failed checking CSR status in NCM"),
			expectedCA:  []byte(""),
			expectedTLS: []byte(""),
		},
		{
			name: "csr-status-pending",
			cr:   &cr,
			p: &Provisioner{
				NCMConfig: &cfg.NCMConfig{
					HTTPClientTimeout:     10 * time.Second,
					HealthCheckerInterval: time.Minute,
					CAID:                  "Mn012Se",
				},
				NCMClient: gen.NewFakeClient(
					gen.SetFakeClientGetCAs(CAsResponse),
					gen.NoErrorFakeClientGetCA(),
					gen.NoErrorFakeClientSendCSR(),
					gen.NoErrorFakeClientDownloadCertificate(),
					gen.NoErrorFakeClientDownloadCertificateInPEM(),
					gen.SetFakeClientCSRStatus(CSRStatusPending)),
				pendingCSRs: &PendingCSRsMap{
					pendingCSRs: map[string]*PendingCSR{},
					mu:          sync.RWMutex{},
				},
				log: testr.New(t),
			},
			err:         ErrCSRNotAccepted,
			expectedCA:  []byte(""),
			expectedTLS: []byte(""),
		},
		{
			name: "csr-status-rejected",
			cr:   &cr,
			p: &Provisioner{
				NCMConfig: &cfg.NCMConfig{
					HTTPClientTimeout:     10 * time.Second,
					HealthCheckerInterval: time.Minute,
					CAID:                  "Mn012Se",
				},
				NCMClient: gen.NewFakeClient(
					gen.SetFakeClientGetCAs(CAsResponse),
					gen.NoErrorFakeClientGetCA(),
					gen.NoErrorFakeClientSendCSR(),
					gen.NoErrorFakeClientDownloadCertificate(),
					gen.NoErrorFakeClientDownloadCertificateInPEM(),
					gen.SetFakeClientCSRStatus(CSRStatusRejected)),
				pendingCSRs: &PendingCSRsMap{
					pendingCSRs: map[string]*PendingCSR{},
					mu:          sync.RWMutex{},
				},
				log: testr.New(t),
			},
			err:         ErrCSRRejected,
			expectedCA:  []byte(""),
			expectedTLS: []byte(""),
		},
		{
			name: "sign-success",
			cr:   &cr,
			p: &Provisioner{
				NCMConfig: &cfg.NCMConfig{
					HTTPClientTimeout:     10 * time.Second,
					HealthCheckerInterval: time.Minute,
					CAID:                  "Mn012Se",
				},
				NCMClient: gen.NewFakeClient(
					gen.SetFakeClientGetCAs(CAsResponse),
					gen.NoErrorFakeClientGetCA(),
					gen.NoErrorFakeClientSendCSR(),
					gen.NoErrorFakeClientDownloadCertificate(),
					gen.NoErrorFakeClientDownloadCertificateInPEM(),
					gen.SetFakeClientCSRStatus(CSRStatusAccepted)),
				pendingCSRs: &PendingCSRsMap{
					pendingCSRs: map[string]*PendingCSR{},
					mu:          sync.RWMutex{},
				},
				log: testr.New(t),
			},
			err:         nil,
			expectedCA:  []byte("-----BEGIN CERTIFICATE-----\nMn012Se...\n-----END CERTIFICATE-----\n"),
			expectedTLS: []byte("-----BEGIN CERTIFICATE-----\nL34FC3RT...\n-----END CERTIFICATE-----\n"),
		},
		{
			name: "sign-success-after-requeuing",
			cr:   &cr,
			p: &Provisioner{
				NCMConfig: &cfg.NCMConfig{
					HTTPClientTimeout:     10 * time.Second,
					HealthCheckerInterval: time.Minute,
					CAID:                  "Mn012Se",
				},
				NCMClient: gen.NewFakeClient(
					gen.SetFakeClientGetCAs(CAsResponse),
					gen.NoErrorFakeClientGetCA(),
					gen.NoErrorFakeClientSendCSR(),
					gen.NoErrorFakeClientDownloadCertificate(),
					gen.SetFakeClientDownloadCertificateInPEMFor(map[string][]byte{"L34FC3RT": matchingCrtPEM}),
					gen.SetFakeClientCSRStatus(CSRStatusAccepted)),
				pendingCSRs: &PendingCSRsMap{
					pendingCSRs: map[string]*PendingCSR{
						"ncm-ns.ncm-certificate": {
							href:    "https://ncm-server.local/requests/EufA12",
							checked: 1,
						},
					},
					mu: sync.RWMutex{},
				},
				log: testr.New(t),
			},
			err:         nil,
			expectedCA:  []byte("-----BEGIN CERTIFICATE-----\nMn012Se...\n-----END CERTIFICATE-----\n"),
			expectedTLS: matchingCrtPEM,
		},
	}

	for _, tc := range testCases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			run(t, tc)
		})
	}
}

// GHSA-wmmx-h3vf-9jxj: a pending CSR href rewritten in the details secret must not hand out another request's certificate.
func TestHandlingCSRRejectsForeignPendingCSR(t *testing.T) {
	type testCase struct {
		name            string
		href            string
		certInPEM       []byte
		wantStatusCheck bool
	}

	testCases := []testCase{
		{
			name:            "accepted-certificate-for-another-identity",
			href:            "https://ncm-server.local/requests/V1CT1M",
			certInPEM:       foreignCrtPEM,
			wantStatusCheck: true,
		},
		{
			name:            "accepted-certificate-same-identity-different-key",
			href:            "https://ncm-server.local/requests/V1CT1M",
			certInPEM:       sameIdentityOtherKeyCrtPEM,
			wantStatusCheck: true,
		},
		{
			name:            "accepted-response-without-certificate",
			href:            "https://ncm-server.local/requests/V1CT1M",
			certInPEM:       []byte("not a certificate"),
			wantStatusCheck: true,
		},
		{
			name: "injected-path",
			href: "https://ncm-server.local/v1/requests/../../users/S0M31D",
		},
		{
			name: "query-in-href",
			href: "https://ncm-server.local/requests/V1CT1M?expand=all",
		},
	}

	for _, tc := range testCases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			req := cr.DeepCopy()
			req.Annotations = map[string]string{cmapi.CertificateNameKey: "ncm-certificate"}

			statusChecked := false
			fakeClient := gen.NewFakeClient(
				gen.SetFakeClientGetCAs(CAsResponse),
				gen.NoErrorFakeClientGetCA(),
				gen.SetFakeClientSendCSRError(errors.New("a new CSR must not be sent by the provisioner itself")),
				gen.NoErrorFakeClientDownloadCertificate(),
				gen.SetFakeClientDownloadCertificateInPEMFor(map[string][]byte{"L34FC3RT": tc.certInPEM}),
				gen.SetFakeClientCSRStatus(CSRStatusAccepted))
			checkStatus := fakeClient.CheckCSRStatusFn
			fakeClient.CheckCSRStatusFn = func(path string) (*ncmapi.CSRStatusResponse, error) {
				statusChecked = true
				return checkStatus(path)
			}

			p := &Provisioner{
				NCMConfig: &cfg.NCMConfig{
					HTTPClientTimeout:     10 * time.Second,
					HealthCheckerInterval: time.Minute,
					CAID:                  "Mn012Se",
				},
				NCMClient: fakeClient,
				pendingCSRs: &PendingCSRsMap{
					pendingCSRs: map[string]*PendingCSR{
						"ncm-ns.ncm-certificate": {href: tc.href, checked: 1},
					},
					mu: sync.RWMutex{},
				},
				log: testr.New(t),
			}

			ca, tls, certID, err := p.Sign(req)
			if !errors.Is(err, ErrPendingCSRMismatch) {
				t.Fatalf("expected a pending CSR mismatch error; got %v", err)
			}
			if len(ca) != 0 || len(tls) != 0 || certID != "" {
				t.Fatalf("expected no certificate data; got ca=%q tls=%q certID=%q", ca, tls, certID)
			}
			if p.pendingCSRs.Has(req.Namespace, "ncm-certificate") {
				t.Fatal("expected the rejected pending CSR to be dropped")
			}
			if statusChecked != tc.wantStatusCheck {
				t.Fatalf("expected CSR status checked=%t; got %t", tc.wantStatusCheck, statusChecked)
			}
		})
	}
}

func TestHandlingCSR(t *testing.T) {
	type testCase struct {
		name string
		cr   *cmapi.CertificateRequest
		p    *Provisioner
		err  error
	}

	run := func(t *testing.T, tc testCase) {
		_, _, _, err := tc.p.Sign(tc.cr)

		if tc.err != nil && err != nil && !strings.Contains(err.Error(), tc.err.Error()) {
			t.Fatalf("%s failed; expected error containing %s; got %s", tc.name, tc.err.Error(), err.Error())
		}
	}

	cr.Annotations = map[string]string{
		cmapi.CertificateNameKey: "ncm-certificate",
	}

	testCases := []testCase{
		{
			name: "csr-status-cannot-be-checked",
			cr:   &cr,
			p: &Provisioner{
				NCMConfig: &cfg.NCMConfig{
					HTTPClientTimeout:     10 * time.Second,
					HealthCheckerInterval: time.Minute,
					CAID:                  "Mn012Se",
				},
				NCMClient: gen.NewFakeClient(
					gen.SetFakeClientGetCAs(CAsResponse),
					gen.NoErrorFakeClientGetCA(),
					gen.NoErrorFakeClientSendCSR(),
					gen.NoErrorFakeClientDownloadCertificate(),
					gen.NoErrorFakeClientDownloadCertificateInPEM(),
					gen.SetFakeClientCSRStatusError(errors.New("cannot established connection"))),
				pendingCSRs: &PendingCSRsMap{
					pendingCSRs: map[string]*PendingCSR{
						"ncm-ns.ncm-certificate": {
							href:    "https://ncm-server.local/requests/EufA12",
							checked: 1,
						},
					},
					mu: sync.RWMutex{},
				},
				log: testr.New(t),
			},
			err: errors.New("failed checking CSR status in NCM"),
		},
		{
			name: "csr-status-pending",
			cr:   &cr,
			p: &Provisioner{
				NCMConfig: &cfg.NCMConfig{
					HTTPClientTimeout:     10 * time.Second,
					HealthCheckerInterval: time.Minute,
					CAID:                  "Mn012Se",
				},
				NCMClient: gen.NewFakeClient(
					gen.SetFakeClientGetCAs(CAsResponse),
					gen.NoErrorFakeClientGetCA(),
					gen.NoErrorFakeClientSendCSR(),
					gen.NoErrorFakeClientDownloadCertificate(),
					gen.NoErrorFakeClientDownloadCertificateInPEM(),
					gen.SetFakeClientCSRStatus(CSRStatusPending)),
				pendingCSRs: &PendingCSRsMap{
					pendingCSRs: map[string]*PendingCSR{
						"ncm-ns.ncm-certificate": {
							href:    "https://ncm-server.local/requests/EufA12",
							checked: 1,
						},
					},
					mu: sync.RWMutex{},
				},
				log: testr.New(t),
			},
			err: ErrCSRNotAccepted,
		},
		{
			name: "csr-status-pending-but-exceeded-check-limit",
			cr:   &cr,
			p: &Provisioner{
				NCMConfig: &cfg.NCMConfig{
					HTTPClientTimeout:     10 * time.Second,
					HealthCheckerInterval: time.Minute,
					CAID:                  "Mn012Se",
				},
				NCMClient: gen.NewFakeClient(
					gen.SetFakeClientGetCAs(CAsResponse),
					gen.NoErrorFakeClientGetCA(),
					gen.NoErrorFakeClientSendCSR(),
					gen.NoErrorFakeClientDownloadCertificate(),
					gen.NoErrorFakeClientDownloadCertificateInPEM(),
					gen.SetFakeClientCSRStatus(CSRStatusPending)),
				pendingCSRs: &PendingCSRsMap{
					pendingCSRs: map[string]*PendingCSR{
						"ncm-ns.ncm-certificate": {
							href:    "https://ncm-server.local/requests/EufA12",
							checked: SingleCSRCheckLimit + 1,
						},
					},
					mu: sync.RWMutex{},
				},
				log: testr.New(t),
			},
			err: ErrCSRCheckLimitExceeded,
		},
		{
			name: "csr-status-postponed",
			cr:   &cr,
			p: &Provisioner{
				NCMConfig: &cfg.NCMConfig{
					HTTPClientTimeout:     10 * time.Second,
					HealthCheckerInterval: time.Minute,
					CAID:                  "Mn012Se",
				},
				NCMClient: gen.NewFakeClient(
					gen.SetFakeClientGetCAs(CAsResponse),
					gen.NoErrorFakeClientGetCA(),
					gen.NoErrorFakeClientSendCSR(),
					gen.NoErrorFakeClientDownloadCertificate(),
					gen.NoErrorFakeClientDownloadCertificateInPEM(),
					gen.SetFakeClientCSRStatus(CSRStatusPostponed)),
				pendingCSRs: &PendingCSRsMap{
					pendingCSRs: map[string]*PendingCSR{
						"ncm-ns.ncm-certificate": {
							href:    "https://ncm-server.local/requests/EufA12",
							checked: 1,
						},
					},
					mu: sync.RWMutex{},
				},
				log: testr.New(t),
			},
			err: ErrCSRRejected,
		},
		{
			name: "csr-status-approved",
			cr:   &cr,
			p: &Provisioner{
				NCMConfig: &cfg.NCMConfig{
					HTTPClientTimeout:     10 * time.Second,
					HealthCheckerInterval: time.Minute,
					CAID:                  "Mn012Se",
				},
				NCMClient: gen.NewFakeClient(
					gen.SetFakeClientGetCAs(CAsResponse),
					gen.NoErrorFakeClientGetCA(),
					gen.NoErrorFakeClientSendCSR(),
					gen.NoErrorFakeClientDownloadCertificate(),
					gen.NoErrorFakeClientDownloadCertificateInPEM(),
					gen.SetFakeClientCSRStatus(CSRStatusApproved)),
				pendingCSRs: &PendingCSRsMap{
					pendingCSRs: map[string]*PendingCSR{
						"ncm-ns.ncm-certificate": {
							href:    "https://ncm-server.local/requests/EufA12",
							checked: 1,
						},
					},
					mu: sync.RWMutex{},
				},
				log: testr.New(t),
			},
			err: ErrCSRNotAccepted,
		},
		{
			name: "csr-status-rejected",
			cr:   &cr,
			p: &Provisioner{
				NCMConfig: &cfg.NCMConfig{
					HTTPClientTimeout:     10 * time.Second,
					HealthCheckerInterval: time.Minute,
					CAID:                  "Mn012Se",
				},
				NCMClient: gen.NewFakeClient(
					gen.SetFakeClientGetCAs(CAsResponse),
					gen.NoErrorFakeClientGetCA(),
					gen.NoErrorFakeClientSendCSR(),
					gen.NoErrorFakeClientDownloadCertificate(),
					gen.NoErrorFakeClientDownloadCertificateInPEM(),
					gen.SetFakeClientCSRStatus(CSRStatusRejected)),
				pendingCSRs: &PendingCSRsMap{
					pendingCSRs: map[string]*PendingCSR{
						"ncm-ns.ncm-certificate": {
							href:    "https://ncm-server.local/requests/EufA12",
							checked: 1,
						},
					},
					mu: sync.RWMutex{},
				},
				log: testr.New(t),
			},
			err: ErrCSRRejected,
		},
		{
			name: "csr-status-unexpected",
			cr:   &cr,
			p: &Provisioner{
				NCMConfig: &cfg.NCMConfig{
					HTTPClientTimeout:     10 * time.Second,
					HealthCheckerInterval: time.Minute,
					CAID:                  "Mn012Se",
				},
				NCMClient: gen.NewFakeClient(
					gen.SetFakeClientGetCAs(CAsResponse),
					gen.NoErrorFakeClientGetCA(),
					gen.NoErrorFakeClientSendCSR(),
					gen.NoErrorFakeClientDownloadCertificate(),
					gen.NoErrorFakeClientDownloadCertificateInPEM(),
					gen.SetFakeClientCSRStatus("unexpected")),
				pendingCSRs: &PendingCSRsMap{
					pendingCSRs: map[string]*PendingCSR{
						"ncm-ns.ncm-certificate": {
							href:    "https://ncm-server.local/requests/EufA12",
							checked: 1,
						},
					},
					mu: sync.RWMutex{},
				},
				log: testr.New(t),
			},
			err: errors.New("unexpected"),
		},
	}

	for _, tc := range testCases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			run(t, tc)
		})
	}
}

func TestRenew(t *testing.T) {
	type testCase struct {
		name        string
		cr          *cmapi.CertificateRequest
		certID      string
		p           *Provisioner
		err         error
		expectedCA  []byte
		expectedTLS []byte
	}

	run := func(t *testing.T, tc testCase) {
		certID := tc.certID
		if certID == "" {
			certID = renewedCertID
		}

		ca, tls, _, err := tc.p.Renew(&cr, certID)

		if tc.err != nil && err == nil {
			t.Fatalf("%s failed; expected error containing %s; got none", tc.name, tc.err.Error())
		}

		if errors.Is(tc.err, ErrCertIDMismatch) && !errors.Is(err, ErrCertIDMismatch) {
			t.Fatalf("%s failed; expected a cert-id mismatch error; got %v", tc.name, err)
		}

		if tc.err != nil && err != nil && !strings.Contains(err.Error(), tc.err.Error()) {
			t.Errorf("%s failed; expected error containing %s; want %s", tc.name, err.Error(), tc.err.Error())
		}

		if string(tc.expectedCA) != string(ca) {
			t.Fatalf("%s failed; got %s; want %s", tc.name, string(ca), string(tc.expectedCA))
		}

		if string(tc.expectedTLS) != string(tls) {
			t.Fatalf("%s failed; got %s; want %s", tc.name, string(tls), string(tc.expectedTLS))
		}
	}

	testCases := []testCase{
		{
			name: "failed-get-cas",
			cr:   &cr,
			p: &Provisioner{
				NCMConfig: &cfg.NCMConfig{
					HTTPClientTimeout:     10 * time.Second,
					HealthCheckerInterval: time.Minute,
					CAID:                  "Mn012Se",
				},
				NCMClient: gen.NewFakeClient(
					gen.SetFakeClientGetCAsError(errFailedGetCAs)),
				pendingCSRs: &PendingCSRsMap{
					pendingCSRs: map[string]*PendingCSR{},
					mu:          sync.RWMutex{},
				},
				log: testr.New(t),
			},
			err:         errFailedGetCAs,
			expectedCA:  []byte(""),
			expectedTLS: []byte(""),
		},
		{
			name: "failed-renew-certificate",
			cr:   &cr,
			p: &Provisioner{
				NCMConfig: &cfg.NCMConfig{
					HTTPClientTimeout:     10 * time.Second,
					HealthCheckerInterval: time.Minute,
					CAID:                  "Mn012Se",
				},
				NCMClient: gen.NewFakeClient(
					gen.SetFakeClientGetCAs(CAsResponse),
					gen.NoErrorFakeClientGetCA(),
					gen.NoErrorFakeClientSendCSR(),
					gen.NoErrorFakeClientDownloadCertificate(),
					gen.SetFakeClientDownloadCertificateInPEMFor(map[string][]byte{"L34FC3RT": matchingCrtPEM}),
					gen.SetFakeClientRenewCertificateError(errors.New("cannot established connection"))),
				pendingCSRs: &PendingCSRsMap{
					pendingCSRs: map[string]*PendingCSR{},
					mu:          sync.RWMutex{},
				},
				log: testr.New(t),
			},
			err:         errors.New("failed to renew certificate"),
			expectedCA:  []byte(""),
			expectedTLS: []byte(""),
		},
		{
			name: "renew-success",
			cr:   &cr,
			p: &Provisioner{
				NCMConfig: &cfg.NCMConfig{
					HTTPClientTimeout:     10 * time.Second,
					HealthCheckerInterval: time.Minute,
					CAID:                  "Mn012Se",
				},
				NCMClient: gen.NewFakeClient(
					gen.SetFakeClientGetCAs(CAsResponse),
					gen.NoErrorFakeClientGetCA(),
					gen.NoErrorFakeClientSendCSR(),
					gen.NoErrorFakeClientDownloadCertificate(),
					gen.SetFakeClientDownloadCertificateInPEMFor(map[string][]byte{"L34FC3RT": matchingCrtPEM}),
					gen.SetFakeClientRenewCertificate("L34FC3RT")),
				pendingCSRs: &PendingCSRsMap{
					pendingCSRs: map[string]*PendingCSR{},
					mu:          sync.RWMutex{},
				},
				log: testr.New(t),
			},
			err:         nil,
			expectedCA:  []byte("-----BEGIN CERTIFICATE-----\nMn012Se...\n-----END CERTIFICATE-----\n"),
			expectedTLS: matchingCrtPEM,
		},
		{
			// A cert-id rewritten to point at somebody else's certificate must be
			// rejected before the renewal request is sent to NCM.
			name:   "renew-rejected-foreign-cert-id",
			cr:     &cr,
			certID: "https://ncm-server.local/certificates/F0R31GN",
			p: &Provisioner{
				NCMConfig: &cfg.NCMConfig{
					HTTPClientTimeout:     10 * time.Second,
					HealthCheckerInterval: time.Minute,
					CAID:                  "Mn012Se",
				},
				NCMClient: gen.NewFakeClient(
					gen.SetFakeClientGetCAs(CAsResponse),
					gen.NoErrorFakeClientGetCA(),
					gen.NoErrorFakeClientSendCSR(),
					gen.NoErrorFakeClientDownloadCertificate(),
					gen.SetFakeClientDownloadCertificateInPEMFor(map[string][]byte{"F0R31GN": foreignCrtPEM}),
					gen.SetFakeClientRenewCertificateError(errors.New("renewal must not be attempted"))),
				pendingCSRs: &PendingCSRsMap{
					pendingCSRs: map[string]*PendingCSR{},
					mu:          sync.RWMutex{},
				},
				log: testr.New(t),
			},
			err:         ErrCertIDMismatch,
			expectedCA:  []byte(""),
			expectedTLS: []byte(""),
		},
		{
			// GHSA-472p-2cfj-h7h7. The requester writes their own CSR, so copying the
			// subject and SANs of a certificate they do not own must not be enough to
			// aim the renewal at it.
			name:   "renew-rejected-same-identity-different-key",
			cr:     &cr,
			certID: "https://ncm-server.local/certificates/C0P13D",
			p: &Provisioner{
				NCMConfig: &cfg.NCMConfig{
					HTTPClientTimeout:     10 * time.Second,
					HealthCheckerInterval: time.Minute,
					CAID:                  "Mn012Se",
				},
				NCMClient: gen.NewFakeClient(
					gen.SetFakeClientGetCAs(CAsResponse),
					gen.NoErrorFakeClientGetCA(),
					gen.NoErrorFakeClientSendCSR(),
					gen.NoErrorFakeClientDownloadCertificate(),
					gen.SetFakeClientDownloadCertificateInPEMFor(map[string][]byte{"C0P13D": sameIdentityOtherKeyCrtPEM}),
					gen.SetFakeClientRenewCertificateError(errors.New("renewal must not be attempted"))),
				pendingCSRs: &PendingCSRsMap{
					pendingCSRs: map[string]*PendingCSR{},
					mu:          sync.RWMutex{},
				},
				log: testr.New(t),
			},
			err:         ErrCertIDMismatch,
			expectedCA:  []byte(""),
			expectedTLS: []byte(""),
		},
		{
			// A cert-id rewritten to an arbitrary API path must not reach NCM either.
			name:   "renew-rejected-injected-path",
			cr:     &cr,
			certID: "https://ncm-server.local/v1/cas/../../requests/S0M31D",
			p: &Provisioner{
				NCMConfig: &cfg.NCMConfig{
					HTTPClientTimeout:     10 * time.Second,
					HealthCheckerInterval: time.Minute,
					CAID:                  "Mn012Se",
				},
				NCMClient: gen.NewFakeClient(
					gen.SetFakeClientGetCAs(CAsResponse),
					gen.NoErrorFakeClientGetCA(),
					gen.NoErrorFakeClientSendCSR(),
					gen.NoErrorFakeClientDownloadCertificate(),
					gen.SetFakeClientDownloadCertificateInPEMFor(map[string][]byte{"L34FC3RT": matchingCrtPEM}),
					gen.SetFakeClientRenewCertificateError(errors.New("renewal must not be attempted"))),
				pendingCSRs: &PendingCSRsMap{
					pendingCSRs: map[string]*PendingCSR{},
					mu:          sync.RWMutex{},
				},
				log: testr.New(t),
			},
			err:         ErrCertIDMismatch,
			expectedCA:  []byte(""),
			expectedTLS: []byte(""),
		},
	}

	for _, tc := range testCases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			run(t, tc)
		})
	}
}
