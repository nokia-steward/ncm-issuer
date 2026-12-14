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
	"bytes"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
	"sync"

	cmapi "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	"github.com/go-logr/logr"
	"github.com/nokia-steward/ncm-issuer/pkg/cfg"
	"github.com/nokia-steward/ncm-issuer/pkg/ncmapi"
	crtmetrics "github.com/nokia-steward/ncm-issuer/pkg/provisioner/metrics"
	ncmutil "github.com/nokia-steward/ncm-issuer/pkg/util"
	"k8s.io/apimachinery/pkg/types"
)

const (
	// SingleCSRCheckLimit defines limit for checking single CSR status returned by NCM.
	// In case of need for manual approval ncm-issuer gives operator around 24h (1440m) to
	// accept CSR manually in NCM before rejecting that request.
	SingleCSRCheckLimit = 1440

	// MaxCAChainDepth bounds how many CA certificates getChainAndWantedCA walks while
	// following issuer references, protecting the controller from an unbounded or cyclic
	// CA chain returned by the NCM API.
	MaxCAChainDepth = 100

	CSRStatusAccepted  = "accepted"
	CSRStatusApproved  = "approved"
	CSRStatusPending   = "pending"
	CSRStatusPostponed = "postponed"
	CSRStatusRejected  = "rejected"
)

var (
	ErrCSRNotAccepted        = errors.New("CSR has not been accepted yet")
	ErrCSRRejected           = errors.New("CSR has been rejected")
	ErrCSRCheckLimitExceeded = errors.New("CSR has not been accepted for too long")

	// ErrCertIDMismatch reports that the stored cert-id cannot be used to renew the
	// requested certificate, either because it is malformed or because it refers to a
	// certificate issued for a different identity. Callers are expected to fall back to
	// a fresh enrollment.
	ErrCertIDMismatch = errors.New("stored cert-id does not refer to a certificate issued for this request")

	// ErrPendingCSRMismatch reports that a pending CSR href is malformed or led to a certificate
	// issued for a different request. The pending entry is dropped and callers should send a new CSR.
	ErrPendingCSRMismatch = errors.New("stored pending CSR does not belong to this request")
)

// ProvisionersMap stores prepared (NCM API Client is configured) and ready to
// use provisioner.
type ProvisionersMap struct {
	Provisioners map[types.NamespacedName]ExternalProvisioner
	mu           sync.RWMutex
}

func NewProvisionersMap() *ProvisionersMap {
	return &ProvisionersMap{
		Provisioners: map[types.NamespacedName]ExternalProvisioner{},
		mu:           sync.RWMutex{},
	}
}

func (pm *ProvisionersMap) Get(namespacedName types.NamespacedName) (ExternalProvisioner, bool) {
	pm.mu.RLock()
	defer pm.mu.RUnlock()

	p, ok := pm.Provisioners[namespacedName]
	return p, ok
}

func (pm *ProvisionersMap) AddOrReplace(namespacedName types.NamespacedName, provisioner ExternalProvisioner) {
	pm.mu.Lock()
	defer pm.mu.Unlock()

	if _, ok := pm.Provisioners[namespacedName]; !ok {
		pm.Provisioners[namespacedName] = provisioner
	} else {
		// The existing provisioner has been found, but IssuerReconcile
		// was triggered again, which may involve a change in configuration.
		pm.Provisioners[namespacedName].Retire()
		delete(pm.Provisioners, namespacedName)
		pm.Provisioners[namespacedName] = provisioner
	}
}

func (pm *ProvisionersMap) Delete(namespacedName types.NamespacedName) {
	pm.mu.Lock()
	defer pm.mu.Unlock()
	if p, ok := pm.Provisioners[namespacedName]; ok {
		p.Retire()
		delete(pm.Provisioners, namespacedName)
	}
}

// Provisioner allows Sign or Renew certificate using NCMClient.
type Provisioner struct {
	NCMConfig   *cfg.NCMConfig
	NCMClient   ncmapi.ExternalClient
	pendingCSRs *PendingCSRsMap
	log         logr.Logger
}

func NewProvisioner(ncmCfg *cfg.NCMConfig, log logr.Logger) (*Provisioner, error) {
	c, err := ncmapi.NewClient(ncmCfg, log.WithName("apiclient"))
	if err != nil {
		return nil, err
	}

	p := &Provisioner{
		NCMConfig: ncmCfg,
		NCMClient: c,
		pendingCSRs: &PendingCSRsMap{
			pendingCSRs: map[string]*PendingCSR{},
			mu:          sync.RWMutex{},
		},
		log: log,
	}
	return p, nil
}

// LoadPendingCSR rehydrates the in-memory pending CSR store from externally persisted state so a controller restart or leader change resumes polling the existing CSR instead of sending a duplicate to NCM.
func (p *Provisioner) LoadPendingCSR(namespace, certName, href string, checked int) {
	if href == "" {
		return
	}
	p.pendingCSRs.Load(namespace, certName, href, checked)
}

// GetPendingCSR returns the current pending CSR href and check counter for a certificate so the caller can persist them across restarts.
func (p *Provisioner) GetPendingCSR(namespace, certName string) (string, int, bool) {
	return p.pendingCSRs.GetState(namespace, certName)
}

// Sign uses NCMClient to communicate with NCM API to sign CertificateRequest.
// NCM policy defines few statuses for CSR, which must be correctly handled
// by ncm-issuer. Thus, CSR status in NCM is checked every time to deduce current
// state - Provisioner stores in pendingCSRs href to pending CSR if request has not been
// accepted during first CertificateRequest.
func (p *Provisioner) Sign(cr *cmapi.CertificateRequest) ([]byte, []byte, string, error) {
	casResponse, err := p.NCMClient.GetCAs()
	if err != nil {
		return nil, nil, "", fmt.Errorf("failed to get CAs, err: %w", err)
	}

	signingCA, found := findCA(casResponse, p.NCMConfig.CAID, p.NCMConfig.CAName)
	if !found {
		return nil, nil, "", fmt.Errorf("CA certificate with the given href or name has not been found")
	}

	certChain, wantedCA, err := p.getChainAndWantedCA(signingCA)
	if err != nil {
		return nil, nil, "", err
	}

	if has := p.pendingCSRs.Has(cr.Namespace, cr.Annotations[cmapi.CertificateNameKey]); has {
		return p.handleAlreadySentCSR(cr, certChain, wantedCA)
	}

	csrResp, err := p.NCMClient.SendCSR(cr.Spec.Request, signingCA, cr.Spec.Duration, p.NCMConfig.ProfileID)
	if err != nil {
		return nil, nil, "", fmt.Errorf("failed to send CSR, err: %w", err)
	}
	crtmetrics.CertificateEnrollmentTotal.Inc()

	requestedCertURLPath, _ := ncmapi.GetPathFromCertHref(csrResp.Href)
	csrStatusResp, err := p.NCMClient.CheckCSRStatus(requestedCertURLPath)
	if err != nil {
		crtmetrics.CertificateEnrollmentFail.Inc()
		return nil, nil, "", fmt.Errorf("failed checking CSR status in NCM, its href: %s, err: %w", csrResp.Href, err)
	}

	if status := csrStatusResp.Status; status == CSRStatusRejected {
		crtmetrics.CertificateEnrollmentFail.Inc()
		return nil, nil, "", ErrCSRRejected
	} else if status != CSRStatusAccepted {
		p.pendingCSRs.Add(cr.Namespace, cr.Annotations[cmapi.CertificateNameKey], csrResp.Href)
		return nil, nil, "", ErrCSRNotAccepted
	}

	leafCertURLPath, _ := ncmapi.GetPathFromCertHref(csrStatusResp.Certificate)
	leafCertInPEM, err := p.NCMClient.DownloadCertificateInPEM(leafCertURLPath)
	if err != nil {
		crtmetrics.CertificateEnrollmentFail.Inc()
		return nil, nil, "", fmt.Errorf("failed to download end-entity certificate in PEM, its href: %s, err: %w", csrStatusResp.Certificate, err)
	}

	ca, tls := p.prepareCAAndTLS(wantedCA, leafCertInPEM, certChain)
	crtmetrics.CertificateEnrollmentSuccess.Inc()
	return ca, tls, csrStatusResp.Certificate, nil
}

// Renew uses NCMClient to communicate with NCM API to renew existing
// certificate.
func (p *Provisioner) Renew(cr *cmapi.CertificateRequest, certID string) ([]byte, []byte, string, error) {
	casResponse, err := p.NCMClient.GetCAs()
	if err != nil {
		return nil, nil, "", fmt.Errorf("failed to get CAs, err: %w", err)
	}

	singingCA, found := findCA(casResponse, p.NCMConfig.CAID, p.NCMConfig.CAName)
	if !found {
		return nil, nil, "", fmt.Errorf("CA certificate with the given HREF or NAME has not been found")
	}

	certChain, wantedCA, err := p.getChainAndWantedCA(singingCA)
	if err != nil {
		return nil, nil, "", err
	}

	// The cert-id lives in a Secret in the requester's own namespace, so it must be
	// checked before it is used to address NCM. Doing this ahead of the renewal keeps a
	// rewritten cert-id from reaching the state-changing call at all.
	certURLPath, err := p.verifyCertIDBelongsToRequest(cr, certID)
	if err != nil {
		return nil, nil, "", err
	}

	renewCertResp, err := p.NCMClient.RenewCertificate(certURLPath, cr.Spec.Duration, p.NCMConfig.ProfileID)
	crtmetrics.CertificateRenewalTotal.Inc()
	if err != nil {
		crtmetrics.CertificateRenewalFail.Inc()
		return nil, nil, "", fmt.Errorf("failed to renew certificate, its href: %s, err: %w", certID, err)
	}

	renewedCertURLPath, _ := ncmapi.GetPathFromCertHref(renewCertResp.Certificate)
	leafCertInPEM, err := p.NCMClient.DownloadCertificateInPEM(renewedCertURLPath)
	if err != nil {
		crtmetrics.CertificateRenewalFail.Inc()
		return nil, nil, "", fmt.Errorf("failed to download renewed certificate in PEM, its href: %s, err: %w", renewCertResp.Certificate, err)
	}

	ca, tls := p.prepareCAAndTLS(wantedCA, leafCertInPEM, certChain)
	crtmetrics.CertificateRenewalSuccess.Inc()
	return ca, tls, renewCertResp.Certificate, nil
}

func (p *Provisioner) PreventRenewal() bool {
	return p.NCMConfig.ReenrollmentOnRenew
}

// verifyCertIDBelongsToRequest validates the stored cert-id and confirms that the NCM certificate it addresses is the one cr renews, returning the resource path to renew.
func (p *Provisioner) verifyCertIDBelongsToRequest(cr *cmapi.CertificateRequest, certID string) (string, error) {
	certURLPath, err := ncmapi.ValidateCertHref(certID)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrCertIDMismatch, err)
	}

	csr, err := ncmutil.DecodeX509CertificateRequestBytes(cr.Spec.Request)
	if err != nil {
		return "", fmt.Errorf("%w: cannot decode the CSR to compare it with the referenced certificate: %w", ErrCertIDMismatch, err)
	}

	// A plain read of the referenced certificate. It tells us whether the cert-id still
	// belongs to this request before anything is modified in NCM.
	existingCertInPEM, err := p.NCMClient.DownloadCertificateInPEM(certURLPath)
	if err != nil {
		return "", fmt.Errorf("failed to download the certificate referenced by cert-id, its href: %s, err: %w", certID, err)
	}

	existingCerts, err := ncmutil.DecodeX509CertificateBytes(existingCertInPEM)
	if err != nil {
		return "", fmt.Errorf("%w: cert-id does not address a certificate: %w", ErrCertIDMismatch, err)
	}

	// Renewal only runs for a private key rotation policy of "Never", so a genuine renewal
	// presents the key of the certificate being renewed.
	if err := certMatchesCSR(existingCerts[0], csr); err != nil {
		return "", fmt.Errorf("%w: %w", ErrCertIDMismatch, err)
	}

	return certURLPath, nil
}

// certInPEMMatchesCSR reports whether the first certificate in certInPEM was issued for the PEM encoded csrInPEM.
func certInPEMMatchesCSR(certInPEM, csrInPEM []byte) error {
	csr, err := ncmutil.DecodeX509CertificateRequestBytes(csrInPEM)
	if err != nil {
		return fmt.Errorf("cannot decode the CSR to compare it with the issued certificate: %w", err)
	}

	certs, err := ncmutil.DecodeX509CertificateBytes(certInPEM)
	if err != nil {
		return fmt.Errorf("NCM did not return a certificate: %w", err)
	}

	return certMatchesCSR(certs[0], csr)
}

// certMatchesCSR reports whether cert was issued for csr, requiring the same public key and every requested identity.
func certMatchesCSR(cert *x509.Certificate, csr *x509.CertificateRequest) error {
	// The key check is what actually ties the two together. Subject and SANs alone would
	// not do, because whoever creates the request also chooses what the CSR asks for.
	if err := certHasCSRPublicKey(cert, csr); err != nil {
		return err
	}

	return certCoversCSRIdentity(cert, csr)
}

// certHasCSRPublicKey reports whether cert carries the public key of csr.
func certHasCSRPublicKey(cert *x509.Certificate, csr *x509.CertificateRequest) error {
	certPublicKey, err := x509.MarshalPKIXPublicKey(cert.PublicKey)
	if err != nil {
		return fmt.Errorf("cannot serialise the public key of the referenced certificate: %w", err)
	}

	csrPublicKey, err := x509.MarshalPKIXPublicKey(csr.PublicKey)
	if err != nil {
		return fmt.Errorf("cannot serialise the public key of the CSR: %w", err)
	}

	if !bytes.Equal(certPublicKey, csrPublicKey) {
		return errors.New("referenced certificate carries a different public key than the CSR")
	}

	return nil
}

// certCoversCSRIdentity reports whether cert carries every identity requested in csr, tolerating additional names that NCM may add on its own.
func certCoversCSRIdentity(cert *x509.Certificate, csr *x509.CertificateRequest) error {
	dnsNames := newLowercaseSet(cert.DNSNames)
	emails := newLowercaseSet(cert.EmailAddresses)

	ips := map[string]struct{}{}
	for _, ip := range cert.IPAddresses {
		ips[ip.String()] = struct{}{}
	}

	uris := map[string]struct{}{}
	for _, uri := range cert.URIs {
		uris[uri.String()] = struct{}{}
	}

	for _, dnsName := range csr.DNSNames {
		if _, ok := dnsNames[strings.ToLower(dnsName)]; !ok {
			return fmt.Errorf("referenced certificate does not include the requested DNS name %q", dnsName)
		}
	}

	for _, email := range csr.EmailAddresses {
		if _, ok := emails[strings.ToLower(email)]; !ok {
			return fmt.Errorf("referenced certificate does not include the requested email address %q", email)
		}
	}

	for _, ip := range csr.IPAddresses {
		if _, ok := ips[ip.String()]; !ok {
			return fmt.Errorf("referenced certificate does not include the requested IP address %q", ip.String())
		}
	}

	for _, uri := range csr.URIs {
		if _, ok := uris[uri.String()]; !ok {
			return fmt.Errorf("referenced certificate does not include the requested URI %q", uri.String())
		}
	}

	if commonName := csr.Subject.CommonName; commonName != "" {
		_, isDNSName := dnsNames[strings.ToLower(commonName)]
		_, isIP := ips[commonName]
		if !strings.EqualFold(cert.Subject.CommonName, commonName) && !isDNSName && !isIP {
			return fmt.Errorf("referenced certificate does not include the requested common name %q", commonName)
		}
	}

	return nil
}

// newLowercaseSet returns the values as a set folded to lower case.
func newLowercaseSet(values []string) map[string]struct{} {
	set := make(map[string]struct{}, len(values))
	for _, value := range values {
		set[strings.ToLower(value)] = struct{}{}
	}
	return set
}

// CheckHealth performs a synchronous probe of the underlying NCM API client and
// returns an error when no API is reachable.
func (p *Provisioner) CheckHealth() error {
	return p.NCMClient.CheckHealth()
}

func (p *Provisioner) Retire() {
	p.NCMClient.StopHealthChecker()
}

// getChainAndWantedCA gets PEM chain and CA certificate using NCMClient, those
// values are needed for both Sign and Renew operations. The order of bytes
// in PEM chain is defined by NCMConfig which also defines which CA certificate
// should be taken into consideration when selecting proper ca.crt
// (given CA certificate in NCMConfig or root CA certificate).
func (p *Provisioner) getChainAndWantedCA(signingCA *ncmapi.CAResponse) ([]byte, []byte, error) {
	var certChain []byte
	lastCheckedCA := signingCA
	visitedCAs := make(map[string]struct{})

	for depth := 0; ; depth++ {
		if depth >= MaxCAChainDepth {
			return nil, nil, fmt.Errorf("CA chain traversal exceeded the maximum allowed depth of %d, aborting to avoid an unbounded walk", MaxCAChainDepth)
		}
		if _, seen := visitedCAs[lastCheckedCA.Href]; seen {
			return nil, nil, fmt.Errorf("detected a cycle in the CA chain at CA certificate with href: %s, aborting", lastCheckedCA.Href)
		}
		visitedCAs[lastCheckedCA.Href] = struct{}{}

		p.log.V(1).Info("Last checked CA certificate in chain", "href", lastCheckedCA.Href)

		lastCheckedCAURLPath, _ := ncmapi.GetPathFromCertHref(lastCheckedCA.Certificates["active"])
		currentCACert, err := p.NCMClient.DownloadCertificate(lastCheckedCAURLPath)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to download CA certificate, its href: %s, err: %w", lastCheckedCA.Certificates["active"], err)
		}

		if isRootCA := lastCheckedCA.Href == currentCACert.IssuerCA || currentCACert.IssuerCA == ""; isRootCA {
			break
		}

		currentCACertInPEM, err := p.NCMClient.DownloadCertificateInPEM(lastCheckedCAURLPath)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to download CA certificate in PEM, its href: %s, err: %w", lastCheckedCA.Certificates["active"], err)
		}
		certChain = addCertToChain(currentCACertInPEM, certChain, p.NCMConfig.LittleEndian)

		lastCheckedCAURLPath, _ = ncmapi.GetPathFromCertHref(currentCACert.IssuerCA)
		lastCheckedCA, err = p.NCMClient.GetCA(lastCheckedCAURLPath)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to get CA certificate, its href: %s, err: %w", currentCACert.IssuerCA, err)
		}
	}

	wantedCA := lastCheckedCA
	if p.NCMConfig.NoRoot && !p.NCMConfig.ChainInSigner {
		wantedCA = signingCA
	}
	p.log.Info("Signing certificate was found and selected according to configuration", "isRootCA", !p.NCMConfig.NoRoot || p.NCMConfig.ChainInSigner, "caName", wantedCA.Name)
	wantedCAURLPath, _ := ncmapi.GetPathFromCertHref(wantedCA.Certificates["active"])
	wantedCAInPEM, err := p.NCMClient.DownloadCertificateInPEM(wantedCAURLPath)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to download signing(root) CA certificate in PEM, its href: %s, err: %w", wantedCA.Certificates["active"], err)
	}
	return certChain, wantedCAInPEM, nil
}

// prepareCAAndTLS prepares values needed for certificate (ca.crt and tls.crt)
// according to NCMConfig.
func (p *Provisioner) prepareCAAndTLS(wantedCA, leafCert, certChain []byte) ([]byte, []byte) {
	var ca, tls []byte
	if p.NCMConfig.ChainInSigner {
		var certChainWithRoot []byte
		certChainWithRoot = append(certChainWithRoot, certChain...)
		certChainWithRoot = addCertToChain(wantedCA, certChainWithRoot, p.NCMConfig.LittleEndian)
		ca = certChainWithRoot
	} else {
		ca = wantedCA
	}

	if !p.NCMConfig.OnlyEECert {
		certChain = addLeafCertToChain(leafCert, certChain, p.NCMConfig.LittleEndian)
		tls = certChain
	} else {
		tls = leafCert
	}
	return ca, tls
}

// handleAlreadySentCSR polls the pending CSR of cr in NCM and returns its certificate once accepted and bound to cr.
func (p *Provisioner) handleAlreadySentCSR(cr *cmapi.CertificateRequest, certChain []byte, wantedCA []byte) ([]byte, []byte, string, error) {
	namespace, certName := cr.Namespace, cr.Annotations[cmapi.CertificateNameKey]
	pendingCSR := p.pendingCSRs.Get(namespace, certName)

	// The href may have been rehydrated from the details secret, which the requester can write.
	csrStatusPath, err := ncmapi.ValidateCertHref(pendingCSR.href)
	if err != nil {
		p.pendingCSRs.Delete(namespace, certName)
		return nil, nil, "", fmt.Errorf("%w: %w", ErrPendingCSRMismatch, err)
	}

	csrStatusResp, err := p.NCMClient.CheckCSRStatus(csrStatusPath)
	if err != nil {
		return nil, nil, "", fmt.Errorf("failed checking CSR status in NCM, its href: %s, err: %w", pendingCSR.href, err)
	}

	switch status := csrStatusResp.Status; status {
	case CSRStatusAccepted:
		var leafCertInPEM []byte
		leafCertURLPath, _ := ncmapi.GetPathFromCertHref(csrStatusResp.Certificate)
		leafCertInPEM, err = p.NCMClient.DownloadCertificateInPEM(leafCertURLPath)
		if err != nil {
			return nil, nil, "", fmt.Errorf("failed to download EE certificate in PEM, its href: %s, err: %w", csrStatusResp.Certificate, err)
		}
		if err = certInPEMMatchesCSR(leafCertInPEM, cr.Spec.Request); err != nil {
			p.pendingCSRs.Delete(namespace, certName)
			return nil, nil, "", fmt.Errorf("%w: %w", ErrPendingCSRMismatch, err)
		}
		p.log.Info("CSR accepted after retries",
			"namespace", namespace,
			"certificateName", certName,
			"href", pendingCSR.href,
			"checks", pendingCSR.checked,
		)
		p.pendingCSRs.Delete(namespace, certName)
		ca, tls := p.prepareCAAndTLS(wantedCA, leafCertInPEM, certChain)
		crtmetrics.CertificateEnrollmentSuccess.Inc()
		return ca, tls, csrStatusResp.Certificate, nil
	case CSRStatusApproved:
		// CSRStatusApproved means that CSR has been approved (by operator) but NCM
		// has yet to Sign generated certificate - this means that in the near future
		// the status of CSR will be CSRStatusAccepted, and we will be able to
		// download that certificate by using NCMClient. Thus, we need to
		// return ErrCSRNotAccepted to requeue CertificateRequest and reset
		// "checked" value in PendingCSR to avoid exceeding SingleCSRCheckLimit.
		p.log.V(1).Info("CSR approved in NCM but certificate not ready yet",
			"namespace", namespace,
			"certificateName", certName,
			"href", pendingCSR.href,
			"checks", pendingCSR.checked,
		)
		p.pendingCSRs.ResetCheckCounter(namespace, certName)
		return nil, nil, "", ErrCSRNotAccepted
	case CSRStatusPending:
		if pendingCSR.checked <= SingleCSRCheckLimit {
			p.pendingCSRs.Increment(namespace, certName)
			err = ErrCSRNotAccepted
		} else {
			// If the status of CSR for a long period of time was CSRStatusPending
			// ncm-issuer will reject PendingCSR returning ErrCSRCheckLimitExceeded
			// to avoid redundant requeuing CertificateRequest - further actions
			// should be taken by operator (certificate re-enrollment in k8s cluster).
			p.log.Info("CSR remained pending in NCM for too long, giving up",
				"namespace", namespace,
				"certificateName", certName,
				"href", pendingCSR.href,
				"checks", pendingCSR.checked,
			)
			p.pendingCSRs.Delete(namespace, certName)
			crtmetrics.CertificateEnrollmentFail.Inc()
			err = ErrCSRCheckLimitExceeded
		}
		return nil, nil, "", err
	case CSRStatusPostponed, CSRStatusRejected:
		// CSRStatusPostponed means that the previous status of CSR was CSRStatusPending.
		// CSR in NCM still can be manipulated, but ncm-issuer is rejecting PendingCSR - further
		// actions should be taken by operator (certificate re-enrollment in k8s cluster).
		p.log.Info("CSR was postponed or rejected in NCM",
			"namespace", namespace,
			"certificateName", certName,
			"href", pendingCSR.href,
			"status", status,
			"checks", pendingCSR.checked,
		)
		p.pendingCSRs.Delete(namespace, certName)
		crtmetrics.CertificateEnrollmentFail.Inc()
		return nil, nil, "", ErrCSRRejected
	default:
		return nil, nil, "", fmt.Errorf("got unexpected status: %s", status)
	}
}
