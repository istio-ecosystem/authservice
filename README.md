# authservice

[![CI](https://github.com/istio-ecosystem/authservice/actions/workflows/ci.yaml/badge.svg)](https://github.com/istio-ecosystem/authservice/actions/workflows/ci.yaml)

An implementation of [Envoy](https://envoyproxy.io) [External Authorization](https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_filters/ext_authz_filter),
focused on delivering authN/Z solutions for [Istio](https://istio.io) and [Kubernetes](https://kubernetes.io).

## Introduction

`authservice` helps delegate the [OIDC Authorization Code Grant Flow](https://openid.net/specs/openid-connect-core-1_0.html#CodeFlowAuth)
to the Istio mesh. `authservice` is compatible with any standard OIDC Provider as well as other Istio End-user Auth features,
including [Authentication Policy](https://istio.io/docs/tasks/security/authn-policy/) and [RBAC](https://istio.io/docs/tasks/security/rbac-groups/).
Together, they allow developers to protect their APIs and web apps without any application code required.

Some of the features it provides:
* Transparent login and logout
  * Retrieves OAuth2 Access tokens, ID tokens, and refresh tokens
* Fine-grained control over which url paths are protected
* Session management
  * Configuration of session lifetime and idle timeouts
  * Refreshes expired tokens automatically
* Compatible with any standard OIDC Provider
* Supports multiple OIDC Providers for same application
* Trusts custom CA certs when talking to OIDC Providers
* Works either at the sidecar or gateway level


## How does authservice work?

[This flowchart](https://miro.com/app/board/o9J_kvus6b4=/) explains how `authservice`
makes decisions at different points in the login lifecycle.

## Logging and IdP request timeouts

Set the top-level `log_format` option in the Authservice JSON configuration to
`json` for one JSON object per line, or `logfmt` (also accepted as `text`) for the
existing text format. Omitting the option preserves logfmt output. For example,
add these fields to your configuration file or the configuration embedded in a
Kubernetes ConfigMap:

```json
{
  "log_level": "info",
  "log_format": "json"
}
```

These fields are part of the full configuration described in the
[configuration reference](config/README.md). Helm deployments should pass them
through the chart's Authservice configuration rather than a separate logging flag.
JSON records include `time`, `level`, `msg`, `scope`, and available request context
such as `x-request-id`. Service failures are visible at `info` verbosity; expected
authentication denials and caller cancellations are not logged as service errors.
Request diagnostics contain metadata, without headers, cookies, token bodies,
callback queries, authorization state, or session IDs. Request timings use the
numeric `duration_ms` field in both formats. Failure logs include a `reason`
category and safe error details when available. Token endpoint rejections can
include a recognized `oauth_error` code.

Discovery, JWKS fetches, token retrieval, refresh, and token exchange use HTTP
clients with a 10-second total timeout, including reading response bodies. Set
`idp_request_timeout_sec` in the OIDC configuration to change the timeout.
Omitting the field in an `oidc_override` inherits the value from
`default_oidc_config`. Set it to zero to use the 10-second default.
Discovery and token calls also honor the caller's earlier deadline or cancellation.
Keep Envoy's ext_authz timeout appropriate for your deployment; a shorter Envoy
deadline cancels discovery and token requests. Authentication failure policy is
unchanged.

Authservice fetches JWKS when it first needs keys to validate a token. Set
`jwks_fetcher.periodic_fetch_interval_sec` to change the cache lifetime. Zero or
an omitted value uses the 20-minute default. Idle instances send no JWKS requests.

The first validation after expiry starts a refresh. Concurrent validations share
that fetch, which stops when the service shuts down. Validations can use the
previous keys for one extra interval after expiry, even if the refresh fails.
After that, or when no keys are cached, validations wait for a fetch. If it
fails, the lookup fails and the next validation retries.

## Contributing

Contributions are very welcome! Please read the [Contributing guidelines](CONTRIBUTING.md)
to get started.

Detailed development instructions can be found in the [Development guide](DEVELOPMENT.md).
