<!-- markdownlint-disable  MD013 MD014 MD033 -->
# ncm-issuer

<div id="top"></div>

[![GitHub Release](https://img.shields.io/github/v/release/nokia-steward/ncm-issuer?style=flat-square&color=blue)](https://github.com/nokia-steward/ncm-issuer/releases)
[![GitHub Stars](https://img.shields.io/github/stars/nokia-steward/ncm-issuer?style=flat-square&color=magenta)](https://github.com/nokia-steward/ncm-issuer)
[![Last Commit](https://img.shields.io/github/last-commit/nokia-steward/ncm-issuer?style=flat-square&color=green)](https://github.com/nokia-steward/ncm-issuer/commits/main)
[![Maintenance](https://img.shields.io/badge/maintenance-active-brightgreen?style=flat-square)](https://github.com/nokia-steward/ncm-issuer)
[![build](https://github.com/nokia-steward/ncm-issuer/actions/workflows/build.yml/badge.svg?branch=main)](https://github.com/nokia-steward/ncm-issuer/actions/workflows/build.yml)
[![e2e](https://github.com/nokia-steward/ncm-issuer/actions/workflows/e2e.yml/badge.svg?branch=main)](https://github.com/nokia-steward/ncm-issuer/actions/workflows/e2e.yml)
[![OpenSSF Scorecard](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fapi.scorecard.dev%2Fprojects%2Fgithub.com%2Fnokia-steward%2Fncm-issuer&query=%24.score&label=openssf%20scorecard&style=flat-square)](https://scorecard.dev/viewer/?uri=github.com/nokia-steward/ncm-issuer)

<p align="center">
   <img src="./assets/ncm-issuer-logo.png" alt="ncm-issuer-logo" width="35%"/>
</p>

ncm-issuer is a [Kubernetes](https://kubernetes.io) controller (external [cert-manager](https://cert-manager.io/) issuer) that allows to integrate with
[Nokia NetGuard Certificate Manager (NCM)](https://www.nokia.com/networks/products/pki-authority-with-netguard-certificate-manager/)
PKI system to sign certificate requests.

The integration with NCM makes it easy to obtain non-self-signed certificates for applications and to ensure that they are valid and up-to-date.

## Table of contents

* [How it works](#how-it-works)
* [Prerequisites](#prerequisites)
* [Resource requirements](#resource-requirements)
* [Installation and configuration](#installation-and-configuration)
  * [Installing using Helm](#installing-using-helm)
    * [Using own (local or remote) registry](#using-own-local-or-remote-registry)
    * [Verifying images and release assets](#verifying-images-and-release-assets)
    * [Upgrading](#upgrading)
    * [Configuration](#configuration)
      * [NCM REST API credentials](#ncm-rest-api-credentials)
      * [TLS without client authentication](#tls-without-client-authentication)
      * [TLS with client authentication](#tls-with-client-authentication)
      * [Server certificate verification](#server-certificate-verification)
      * [Using an outbound HTTP(S) proxy](#using-an-outbound-https-proxy)
* [Custom resource definitions (CRDs)](#custom-resource-definitions-crds)
  * [Issuer resource](#issuer-resource)
  * [ClusterIssuer resource](#clusterissuer-resource)
  * [Issuer and ClusterIssuer fields overview](#issuer-and-clusterissuer-fields-overview)
* [Usage](#usage)
  * [Create an Issuer](#create-an-issuer)
  * [Signing certificate](#signing-certificate)
  * [Renewing or re-enrolling certificate](#renewing-or-re-enrolling-certificate)
* [Troubleshooting](#troubleshooting)
* [Getting help](#getting-help)
* [Contributing](#contributing)

## How it works

cert-manager manages the certificate lifecycle in Kubernetes but it cannot talk to NCM. ncm-issuer adds
that capability as an [external issuer](https://cert-manager.io/docs/contributing/external-issuers/),
the extension mechanism cert-manager provides for certificate authorities that are not built into it.

The two components never call each other. Both are Kubernetes controllers, so they exchange Kubernetes
objects instead:

1. You apply a `Certificate` with `issuerRef.group` set to `certmanager.ncm.nokia.com`.
2. cert-manager generates a private key, builds a CSR and creates an approved `CertificateRequest`.
3. ncm-issuer picks up requests addressed to its own group, sends the CSR to the NCM REST API and writes
   the signed certificate back into the status of that same `CertificateRequest`.
4. cert-manager stores the result in the `Secret` named by `spec.secretName` and later starts renewal.

The private key is generated in the cluster by cert-manager. It is never sent to NCM.

For the full walkthrough, including who owns which step and answers to common deployment questions, see
[How it works](https://nokia-steward.github.io/ncm-issuer/docs/documentation/how-it-works/) in the documentation.

## Prerequisites

Prerequisites for building and using ncm-issuer:

* [NCM](https://www.nokia.com/networks/products/pki-authority-with-netguard-certificate-manager/) release 24 or later,
* [Kubernetes](https://kubernetes.io) version 1.26 - 1.37,
* [cert-manager](https://cert-manager.io/) version 1.3.0 or later,
* Kubernetes container runtime like Docker, containerd or CRI-O,
* [Helm](https://helm.sh/docs/intro/install/) v3.

## Resource requirements

The following resource requirements are based on the default configuration for ncm-issuer:

| Resource Type | Configuration | CPU | Memory | Disk (per node) |
|:--------------|:--------------|:----|:-------|:----------------|
| **Minimum** | Single replica, no sidecar | 400m (0.4 cores) | 500Mi | 500 MB |
| **With sidecar** | Single replica, troubleshooting sidecar enabled | 800m (0.8 cores) | 1000Mi (1 Gi) | 1 GB |
| **High Availability** | Multiple replicas (leader election enabled) | 400m × replicas | 500Mi × replicas | 500 MB + (100 MB × replicas) |

**Container Image Sizes:**
* ncm-issuer: ~18 MB
* ncm-issuer-utils (optional sidecar): ~170 MB

**Note**: These requirements are for the ncm-issuer component only. Additional resources are required for cert-manager, which is a separate dependency. The actual resource consumption may vary based on:
* Number of Issuer/ClusterIssuer resources
* Certificate request frequency
* NCM API response times
* Logging verbosity level

## Installation and configuration

### Installing using Helm

The easiest way to install ncm-issuer in a Kubernetes cluster is to use Helm. The container image will be downloaded automatically from the public registry.

<img src="./assets/installation.gif" alt="installation"/>

The chart is published on GitHub Pages as a public Helm chart repository at
`https://nokia-steward.github.io/ncm-issuer/charts` (this URL is consumed by the `helm` CLI which fetches `/index.yaml` from it).

Pick one of the three install flows below based on your situation. They are equivalent in the resulting deployment. The first flow does not require cloning the repository.

> The Helm repo alias `nokia` used below is just a local nickname picked at `helm repo add`. You can use any name you want.

#### From the public Helm chart repository (recommended)

Add the repository:

  ```bash
  $ helm repo add nokia https://nokia-steward.github.io/ncm-issuer/charts
  ```

> If you added the repository before ncm-issuer moved to the `nokia-steward` organization, `helm repo update` fails because the old `https://nokia.github.io/ncm-issuer/charts` URL is gone. Repoint the existing alias with `helm repo add nokia https://nokia-steward.github.io/ncm-issuer/charts --force-update`.

Update the local Helm chart cache:

  ```bash
  $ helm repo update
  ```

Install ncm-issuer:

  ```bash
  $ helm install \
  ncm-issuer nokia/ncm-issuer \
  --version 1.3.2-chart \
  --create-namespace --namespace ncm-issuer
  ```

Chart versions from 1.1.7 on end in `-chart`, for example `1.3.2-chart`. Helm treats them as pre-releases and skips them unless you pass `--version` or `--devel`. Without either flag it picks the old `1.1.6` chart.

To list available chart versions:

  ```bash
  $ helm search repo nokia/ncm-issuer --devel -l
  ```

#### From a packaged chart (`.tgz`)

Useful when working offline or behind a corporate mirror. Pull the packaged chart:

  ```bash
  $ helm pull nokia/ncm-issuer --version 1.3.2-chart
  ```

This produces a file like `ncm-issuer-<chart-version>.tgz` in the current directory. Install it directly:

  ```bash
  $ helm install \
  ncm-issuer ./ncm-issuer-<chart-version>.tgz \
  --create-namespace --namespace ncm-issuer
  ```

You can also download the `.tgz` manually from the chart repository (URLs are listed in [`index.yaml`](https://nokia-steward.github.io/ncm-issuer/charts/index.yaml)) or mirror it to an internal artifact store before installing.

#### From a cloned repository (development / customization)

Use this flow if you want to modify the chart sources or build everything from `main`:

  ```bash
  $ git clone https://github.com/nokia-steward/ncm-issuer.git
  $ cd ncm-issuer
  $ helm install \
  ncm-issuer ./helm \
  --create-namespace --namespace ncm-issuer
  ```

#### Using own (local or remote) registry

In case you want to use your own registry, just change the value pointing to a specific registry
in the `values.yaml` file in directory that contains Helm files. Then just repeat the steps
mentioned above.

  ```bash
  sed -i "s|ghcr.io/nokia-steward|<your-registry>|g" values.yaml
  ```

**:warning: Warning:** Using this command will also change the registry pointing to the image location of troubleshooting sidecar.
Bear this in mind if you want to use sidecar as well.

However, if you do not know where to get image from, because you cloned the repository
just use the command:

  ```bash
  $ make docker-build
  ```

or (if you also want to save image)

  ```bash
  $ make docker-save
  ```

Saved image should appear in the path `./builds/ncm-issuer-images/`.

#### Verifying images and release assets

From 1.3.0 both container images and the files attached to each GitHub release carry a signed build provenance attestation. Check an image with the [GitHub CLI](https://cli.github.com/):

  ```bash
  $ gh attestation verify oci://ghcr.io/nokia-steward/ncm-issuer:1.3.2 --repo nokia-steward/ncm-issuer
  ```

Each release also carries SPDX and CycloneDX SBOMs, source archives and a SHA-256 checksum file. [Verifying images and release assets](https://nokia-steward.github.io/ncm-issuer/docs/documentation/installation/#verifying-images-and-release-assets) lists every asset and shows how to verify the downloads.

### Upgrading

Upgrade ncm-issuer in place with `helm upgrade`. Existing `Issuer`, `ClusterIssuer` and `Certificate` resources are kept.
Do not uninstall the chart or delete the ncm-issuer CRDs to upgrade, because that deletes every `Issuer` and `ClusterIssuer` in the cluster.

  ```bash
  $ helm get values ncm-issuer -n ncm-issuer -o yaml > my-values.yaml
  $ helm repo update
  $ helm upgrade ncm-issuer nokia/ncm-issuer --version <chart-version> -n ncm-issuer -f my-values.yaml
  ```

Replace `<chart-version>` with the chart version of the target release, for example `1.3.2-chart`.
Do not use `--reuse-values`. It keeps the values of the installed chart, including its image tags, so the upgrade either keeps the old images running or fails to render.
[Upgrading](https://nokia-steward.github.io/ncm-issuer/docs/documentation/upgrading/) covers the checks before and after the upgrade, rollback and the changes to look at when upgrading across 1.2.0, 1.2.1, 1.2.2, 1.3.0, 1.3.1 and 1.3.2.

### Configuration

To make the ncm-issuer work properly, it is necessary to create few Kubernetes secrets
that contains credentials to NCM REST API and TLS configuration.

<img src="./assets/configuration.gif" alt="configuration" />

#### NCM REST API credentials

  ```bash
  $ kubectl create secret generic \
  <secret-name> \
  -n <namespace> \
  --from-literal=username=<username> \
  --from-literal=usrPassword=<password>
  ```

#### TLS without client authentication

  ```bash
  $ kubectl create secret generic \
  <secret-name> \
  -n <namespace> \
  --from-file=cacert=<ca-for-tls.pem>
  ```

#### TLS with client authentication

  ```bash
  $ kubectl create secret generic \
  <secret-name> \
  -n <namespace> \
  --from-file=cacert=<ca-for-tls.pem> \
  --from-file=key=<client-auth-pkey.pem> \
  --from-file=cert=<client-auth-cert.pem>
  ```

To make sure that specific secret have been created correctly, you can check this
by using command:

  ```bash
  $ kubectl -n <namespace> describe secrets <secret-name>
  ```

#### Server certificate verification

For any `https://` NCM endpoint (`mainAPI` or `backupAPI`) `ncm-issuer` verifies the NCM REST API server
certificate by default:

* when `tlsRef` provides a `cacert`, that bundle is used as the trust anchor,
* when no `cacert` is provided, the server certificate is validated against the container's system trust store,
* the client certificate configured for mTLS is always presented, independently of the verification mode.

The same trust configuration applies to both the main API and the backup API whenever either one uses `https://`.

Verification can be turned off (insecure, intended for testing only) by setting
`.spec.provisioner.insecureSkipVerify` to `true`.

> **:warning: Breaking change in `1.2.2-1.2.2` - server certificate verification is now enabled by default.**
>
> Before `1.2.2-1.2.2`, an `https://` `mainAPI` or `backupAPI` **silently skipped server certificate verification**
> when no `tlsRef` was configured and when the referenced Secret omitted `cacert`. From `1.2.2-1.2.2` these
> connections are verified by default.
>
> **If your NCM REST API uses a certificate signed by a private CA and you did not previously supply `cacert`,
> the controller will now fail to connect after upgrading** (the issuer reports `Ready=False` with reason `Error`).
> Before upgrading, do one of the following:
>
> * **Recommended:** add the CA bundle as the `cacert` entry of the Secret referenced by `tlsRef` (see [TLS without client authentication](#tls-without-client-authentication)).
> * If your NCM certificate is already trusted by the container's system trust store, no change is needed.
> * **Not recommended (testing only):** set `.spec.provisioner.insecureSkipVerify: true` to keep the previous insecure behavior.

#### Using an outbound HTTP(S) proxy

If your Kubernetes cluster does not have direct egress connectivity to the NCM instance, configure an
HTTP(S) proxy for the `ncm-issuer` controller pod. When installed via Helm, set:

```yaml
proxy:
  httpsProxy: "http://proxy.example:3128"
  httpProxy: "http://proxy.example:3128"
  noProxy: "localhost,127.0.0.1,.cluster.local,10.96.0.0/12"
```

This injects `HTTP_PROXY` / `HTTPS_PROXY` / `NO_PROXY` (and lowercase equivalents) and is honored by Go's
HTTP client. The variables also apply to the controller's calls to the Kubernetes API server, which it reaches
by IP address. Add the cluster's service network to `noProxy` (`10.96.0.0/12` above is the kubeadm default),
otherwise those calls go through the proxy as well.

## Custom resource definitions (CRDs)

### Issuer resource

Below is an example `yaml` file containing `Issuer` definition:

  ```yaml
  apiVersion: certmanager.ncm.nokia.com/v1
  kind: Issuer
  metadata:
    name: example-ncm-issuer
    namespace: ncm-ns
  spec:
    # caName or caID is always required.
    caName: ncm-ca
    caID: e1DefAscx
    provisioner:
      # mainAPI is always required.
      mainAPI: https://nokia-ncm.local
      backupAPI: https://nokia-backup-ncm.local
      httpClientTimeout: 10s
      healthCheckerInterval: 1m
      # authRef is always required.
      authRef:
        name: ncm-rest-auth
        namespace: ncm-ns
      tlsRef:
        name: ncm-tls
        namespace: ncm-ns
      # insecureSkipVerify disables server certificate verification (insecure, testing only).
      # insecureSkipVerify: false
    profileId: "101"
    useProfileIDForRenew: true
    reenrollmentOnRenew: true
    noRoot: true
    chainInSigner: false
    onlyEECert: true
  ```

**:warning: Warning:** With release `1.1.0-1.1.0` the name of some fields in `Issuer` has changed, but old names are
still supported and can be used (this applies to: `CASNAME`, `CASHREF`, `ncmSERVER`, `ncmSERVER2`, `secretName`,
`tlsSecretName`, `authNameSpace`).

### ClusterIssuer resource

With the `ClusterIssuer`, the definition does not differ from that presented
with `Issuer`, and the only differences are in the field `kind` and the non-existence of field
`.metadata.namespace` due to `Cluster` scope reasons.

  ```yaml
  apiVersion: certmanager.ncm.nokia.com/v1
  kind: ClusterIssuer
  metadata:
    name: example-ncm-clusterissuer
  spec:
    ...
  ```

### Issuer and ClusterIssuer fields overview

| Field                                     | Description                                                                                                                                                                                                                                                                     | Supported from |
|:------------------------------------------|:--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|:--------------:|
| `.spec.caName`                            | Name of an existing CA in the NCM, which will be used to issue certificates. The name must match exactly (required if `.spec.caID` is not specified) |  1.1.0-1.1.0   |
| `.spec.caID`                              | ID of an existing CA in the NCM, the last part of its HREF, which will be used to issue certificates (required if `.spec.caName` is not specified) |  1.1.0-1.1.0   |
| `.spec.provisioner.mainAPI`               | The URL to the main NCM REST API (always required). It may include the REST base path, as in `http://ncm.example:8084/rest`                                                                                                                                                     |  1.1.0-1.1.0   |
| `.spec.provisioner.backupAPI`             | The URL to the backup NCM REST API in case of the lack of connection to the main one. It may include the REST base path                                                                                                                                                         |  1.1.0-1.1.0   |
| `.spec.provisioner.httpClientTimeout`     | Maximum amount of time that the HTTP client will wait for a response from NCM REST API before aborting the request                                                                                                                                                              |  1.1.0-1.1.0   |
| `.spec.provisioner.healthCheckerInterval` | The time interval between each NCM REST API health check                                                                                                                                                                                                                        |  1.1.0-1.1.0   |
| `.spec.provisioner.authRef`               | Reference to a Secret containing the credentials (user and password) needed for making requests to NCM REST API (always required). A namespaced `Issuer` always reads it from its own namespace and ignores the `namespace` field |  1.1.0-1.1.0   |
| `.spec.provisioner.tlsRef`                | Reference to a Secret containing the CA bundle (`cacert`) used to verify HTTPS connections to the NCM REST API together with an optional client key and cert (`key`, `cert`) for mTLS. When `cacert` is omitted the server certificate is verified against the system trust store. Verification is only disabled when `.spec.provisioner.insecureSkipVerify` is set to `true`. A namespaced `Issuer` always reads it from its own namespace and ignores the `namespace` field |  1.1.0-1.1.0   |
| `.spec.provisioner.insecureSkipVerify`    | Disables verification of the NCM REST API server certificate for HTTPS connections. Insecure and intended only for testing. Defaults to `false` so the server certificate is verified against the `tlsRef` CA bundle when provided or the system trust store                       |  1.2.2-1.2.2   |
| `.spec.reenrollmentOnRenew`               | Deprecated, use `privateKey.rotationPolicy` in the `Certificate` instead. Forces re-enrollment for certificates that would otherwise be renewed through NCM `/update`, which happens only with `privateKey.rotationPolicy: Never` |  1.0.1-1.0.0   |
| `.spec.profileId`                         | Entity profile ID in NCM, optional; needs to be in double quotes                                                                                                                                                                                                                |  1.0.1-1.0.0   |
| `.spec.noRoot`                            | Determines whether issuing CA certificate should be included in issued certificate CA field (ca.crt) instead of root CA certificate                                                                                                                                             |  1.0.1-1.0.0   |
| `.spec.chainInSigner`                     | Determines whether certificate chain should be included in issued certificate CA field (ca.crt - root CA certificate + intermediate CA certificates + singing CA certificate)                                                                                                   |  1.0.3-1.0.2   |
| `.spec.onlyEECert`                        | Determines whether only end-entity certificate should be included in issued certificate TLS field (tls.crt)                                                                                                                                                                     |  1.0.3-1.0.2   |

**:x: Deprecated:** The following fields are not recommended to be used anymore!

| Field                 | Description                                                                                                      | Supported from |
|:----------------------|:-----------------------------------------------------------------------------------------------------------------|:--------------:|
| `.spec.CASNAME`       | Name of an existing CA in the NCM, which will be used to issue certificates                                      |  1.0.1-1.0.0   |
| `.spec.CASHREF`       | Unique HREF identifier for existing CA in the NCM, which will be used to issue certificates                      |  1.0.1-1.0.0   |
| `.spec.ncmSERVER`     | The URL to the main NCM REST API                                                                                 |  1.0.1-1.0.0   |
| `.spec.ncmSERVER2`    | The URL to the backup NCM REST API in case of the lack of connection to the main one                             |  1.0.3-1.0.2   |
| `.spec.SecretName`    | The name of Secret which contains the credentials (user and password) needed for making requests to NCM REST API |  1.0.1-1.0.0   |
| `.spec.authNameSpace` | The name of namespace in which Secret to NCM REST API credentials can be found                                   |  1.0.1-1.0.0   |
| `.spec.tlsSecretName` | The name of Secret which contains CA bundle used to verify connections to the NCM REST API                       |  1.0.1-1.0.0   |

## Usage

### Create an Issuer

Once the deployment is up and running, you are ready to create your first `Issuer`!

<img src="./assets/creating-issuer.gif" alt="creating-issuer" />

The following is an example `Issuer` created for the namespace `example-ncm-ns`:

  ```bash
  $ cat << EOF | kubectl apply -f -
  apiVersion: certmanager.ncm.nokia.com/v1
  kind: Issuer
  metadata:
    name: example-ncm-issuer
    namespace: example-ncm-ns
  spec:
    caName: ncm-ca
    provisioner:
      mainAPI: https://nokia-ncm.local
      authRef:
        name: ncm-rest-auth
        namespace: example-ncm-ns
  EOF
  ```

After creating the `Issuer`, we should now be able to check its status:

  ```bash
  $ kubectl get ncmissuers -n example-ncm-ns
  NAME                 AGE   READY   REASON     MESSAGE
  example-ncm-issuer   3s    True    Verified   Signing CA verified and ready to sign certificates
  ```

The above output tells us that our `Issuer` is ready to sign certificates!

### Signing certificate

Once the `Issuer` was successfully created, it is now time to sign the first certificate:

<img src="./assets/signing-certificate.gif" alt="signing-certificate" />

  ```bash
  $ cat << EOF | kubectl apply -f -
  apiVersion: cert-manager.io/v1
  kind: Certificate
  metadata:
    name: example-ncm-certificate
    namespace: example-ncm-ns
  spec:
    duration: 4382h
    commonName: example-ncm-certificate-nokia-ncm.local
    dnsNames:
    - example-ncm-certificate-nokia-ncm.local
    subject:
      countries:
      - PL
      organizationalUnits:
      - Security
      organizations:
      - Nokia
    usages:
    - server auth
    - data encipherment
    secretName: example-ncm-certificate-nokia-ncm-tls
    issuerRef:
      group: certmanager.ncm.nokia.com
      kind: Issuer
      name: example-ncm-issuer
  EOF
  ```

NOTE: Duration parameter is ignored, unless NCM release >= `24.11` (with REST API >= `1.13`) is used and CA's `set-validity-period` policy module's `Overwrite Old` parameter is set to false (in such case the duration parameter is taken into consideration for new enrollments, re-enrollments and renewals).

Then we can check the status of our newly issued certificate:

  ```bash
  $ kubectl get certificates -n example-ncm-ns
  NAME                      READY   SECRET                                  AGE
  example-ncm-certificate   True    example-ncm-certificate-nokia-ncm-tls   17s
  ```

and whether it has corresponding Secret referenced:

  ```bash
  $ kubectl get secrets -n example-ncm-ns
  NAME                                    TYPE                                  DATA   AGE
  default-token-g2f47                     kubernetes.io/service-account-token   3      18m
  example-ncm-certificate-details         Opaque                                1      22s
  example-ncm-certificate-nokia-ncm-tls   kubernetes.io/tls                     3      22s
  ```

Additionally, in NCM GUI we can also find our newly issued certificate.

### Renewing or re-enrolling certificate

When it comes to renewing or re-enrolling certificates, ncm-issuer will take care of this and
do it before the certificate expires (the renewal grace period
depends on the defined values in `Certificate` resource).

You can define what operation ncm-issuer should perform in such a case by
setting certain PK rotation policy in the `Certificate` resource.

|               Field               |  Operation   |                        Value                        |
|:---------------------------------:|:------------:|:---------------------------------------------------:|
| `.spec.privateKey.rotationPolicy` | Re-enrollment | `Always` or **field omitted**                     |
| `.spec.privateKey.rotationPolicy` |   Renewal    | `Never` (**must be set explicitly**)              |

**:loudspeaker: Attention:** From **ncm-issuer 1.1.8** onwards, omitting `.spec.privateKey.rotationPolicy`
means **re-enrollment** (private key rotation) instead of renewal. This aligns ncm-issuer behaviour with
cert-manager **v1.18.0+**, where the default rotation policy changed from `Never` to `Always`.
If you require a true renew-with-same-key flow, set `.spec.privateKey.rotationPolicy` to `Never` explicitly.

**NOTE:** There is also a deprecated option for enforcing the re-enrollment on
renewal in the definition of `Issuer` or `ClusterIssuer` resource: set `.spec.reenrollmentOnRenew`
to **true**. Use `.spec.privateKey.rotationPolicy` in the `Certificate` instead.

**NOTE:** ncm-issuer records the issued certificate in the `<certificate-name>-details` Secret and uses that
reference to renew the right certificate in NCM. Before renewing it checks that the referenced certificate has the
public key of the request and every requested common name, DNS name, IP address, email address and URI. If it does
not, for example because the common name changed, names were added to the `Certificate` or the Secret was edited,
ncm-issuer re-enrolls instead of renewing and records a `CertIDRejected` event on the `CertificateRequest`. Other
subject fields such as O, OU or C are not compared. Removing a name does not prevent a renewal.

You can also trigger renewal or re-enrolling operation manually using one of the commands below.

In case you use [cmctl](https://cert-manager.io/docs/reference/cmctl/):

  ```bash
  $ cmctl renew <certificate> -n <namespace>
  ```

  In case you have [cert-manager kubectl plugin](https://cert-manager.io/docs/reference/cmctl/#kubectl-plugin):

  ```bash
  $ kubectl cert-manager renew <certificate> -n <namespace>
  ```

## Troubleshooting

In case of any problem, besides checking the status of created resources,
you can also check the `ncm-issuer` pod logs:

  ```bash
  $ kubectl -n ncm-issuer logs -f `kubectl get pods -A -l app=ncm-issuer -o jsonpath='{.items[0].metadata.name}'`
  ```

If you deployed troubleshooting sidecar as well, you can check the `ncm-issuer` pod logs this way:

  ```bash
  $ kubectl -n ncm-issuer logs -c ncm-issuer -f `kubectl get pods -A -l app=ncm-issuer -o jsonpath='{.items[0].metadata.name}'`
  ```

In the case you want to increase logging verbosity level, change the `logging.logLevel` in `values.yaml` to
the desired value and update your deployment. To get all possible log messages, simply set the
`logging.logLevel` to **3**, you can also additionally change the `logging.stacktraceLevel` to
`error`.

There is also the possibility of using sidecar for troubleshooting purposes - just change the value of
`sidecar.enabled` to **true** in `values.yaml` and update your deployment.

<p align="right">(<a href="#top">back to top</a>)</p>

## Getting help

[SUPPORT.md](SUPPORT.md) lists where to ask and what to include in a bug report. Security
vulnerabilities go through the private process in [SECURITY.md](SECURITY.md) rather than a public
issue.

<p align="right">(<a href="#top">back to top</a>)</p>

## Contributing

Pull requests are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) covers the development setup, the build
and test commands, the coding conventions and how a change gets reviewed.

<p align="right">(<a href="#top">back to top</a>)</p>
