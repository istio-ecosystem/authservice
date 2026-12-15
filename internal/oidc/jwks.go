// Copyright 2025 Tetrate
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package oidc

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/tetratelabs/run"
	"github.com/tetratelabs/telemetry"

	oidcv1 "github.com/istio-ecosystem/authservice/config/gen/go/v1/oidc"
	"github.com/istio-ecosystem/authservice/internal"
	inthttp "github.com/istio-ecosystem/authservice/internal/http"
)

var (
	// ErrJWKSParse is returned when the JWKS document cannot be parsed.
	ErrJWKSParse = errors.New("error parsing JWKS document")
	// ErrJWKSFetch is returned when the JWKS document cannot be fetched.
	ErrJWKSFetch = errors.New("error fetching JWKS document")

	_ run.ServiceContext = (*DefaultJWKSProvider)(nil)
)

// DefaultFetchInterval is the default interval to use when none is set.
const DefaultFetchInterval = 1200 * time.Second

// JWKSProvider provides a JWKS set for a given OIDC configuration.
type JWKSProvider interface {
	// Get the JWKS for the given OIDC configuration
	Get(context.Context, *oidcv1.OIDCConfig) (jwk.Set, error)
}

// DefaultJWKSProvider provides a JWKS set
type DefaultJWKSProvider struct {
	log            telemetry.Logger
	clock          Clock
	cacheMu        sync.Mutex
	cache          map[jwksCacheKey]*jwksEntry
	tlsPool        inthttp.TLSConfigPool
	started        chan struct{}
	serviceContext context.Context
}

// NewJWKSProvider returns a new JWKSProvider.
func NewJWKSProvider(tlsPool inthttp.TLSConfigPool) *DefaultJWKSProvider {
	return &DefaultJWKSProvider{
		log:     internal.Logger(internal.JWKS),
		cache:   make(map[jwksCacheKey]*jwksEntry),
		tlsPool: tlsPool,
		started: make(chan struct{}),
	}
}

// Name of the JWKSProvider run.Unit
func (j *DefaultJWKSProvider) Name() string { return "JWKS" }

func (j *DefaultJWKSProvider) ServeContext(ctx context.Context) error {
	j.serviceContext = ctx
	close(j.started)
	<-ctx.Done()
	return nil
}

type jwksCacheKey struct {
	uri, proxy, ca, caFile       string
	timeout, interval, caRefresh time.Duration
	skipVerify                   bool
}

// Each fetch publishes its result to all waiting requests by closing ready.
type jwksEntry struct {
	client  *http.Client
	ready   chan struct{}
	keys    jwk.Set
	err     error
	expires time.Time
	stale   *jwksEntry // Last successful result, guarded by cacheMu.
}

// Get the JWKS for the given OIDC configuration
func (j *DefaultJWKSProvider) Get(ctx context.Context, config *oidcv1.OIDCConfig) (jwk.Set, error) {
	if config.GetJwksFetcher() != nil {
		select {
		case <-j.started: // wait until the service is fully started
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		return j.fetchDynamic(ctx, config)
	}
	return j.fetchStatic(config.GetJwks())
}

func (j *DefaultJWKSProvider) fetchDynamic(ctx context.Context, config *oidcv1.OIDCConfig) (jwk.Set, error) {
	fetcher := config.GetJwksFetcher()
	key := jwksCacheKey{
		uri:        fetcher.JwksUri,
		interval:   time.Duration(fetcher.PeriodicFetchIntervalSec) * time.Second,
		timeout:    inthttp.IDPRequestTimeout(config),
		proxy:      config.GetProxyUri(),
		ca:         config.GetTrustedCertificateAuthority(),
		caFile:     config.GetTrustedCertificateAuthorityFile(),
		caRefresh:  config.GetTrustedCertificateAuthorityRefreshInterval().AsDuration(),
		skipVerify: internal.BoolStrValue(config.GetSkipVerifyPeerCert()),
	}
	if key.interval == 0 {
		key.interval = DefaultFetchInterval
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	entry, err := j.lookup(key, config)
	if err != nil {
		return nil, err
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-j.serviceContext.Done():
		return nil, j.serviceContext.Err()
	case <-entry.ready:
		return entry.keys, entry.err
	}
}

func (j *DefaultJWKSProvider) lookup(key jwksCacheKey, config *oidcv1.OIDCConfig) (*jwksEntry, error) {
	j.cacheMu.Lock()
	defer j.cacheMu.Unlock()

	now := j.clock.Now()
	prev := j.cache[key]
	if prev != nil {
		// A failed refresh must not extend the original grace period.
		if prev.stale != nil && now.Before(prev.stale.expires.Add(key.interval)) {
			return prev.stale, nil
		}
		select {
		case <-prev.ready:
			if now.Before(prev.expires) {
				return prev, nil
			}
		default:
			return prev, nil
		}
	}

	entry := &jwksEntry{ready: make(chan struct{})}
	if prev != nil {
		entry.client = prev.client
		if prev.keys != nil && now.Before(prev.expires.Add(key.interval)) {
			entry.stale = prev
		}
	} else {
		client, err := inthttp.NewHTTPClient(config, j.tlsPool, internal.Logger(internal.IDP))
		if err != nil {
			return nil, err
		}
		entry.client = client
	}
	j.cache[key] = entry
	go j.refresh(key, entry)
	if entry.stale != nil {
		return entry.stale, nil
	}
	return entry, nil
}

func (j *DefaultJWKSProvider) refresh(key jwksCacheKey, entry *jwksEntry) {
	keys, err := fetchJWKS(j.serviceContext, entry.client, key.uri)
	if err != nil && entry.stale != nil {
		log := j.log.With("operation", "jwks_refresh")
		if endpoint, parseErr := url.Parse(key.uri); parseErr == nil {
			log = log.With("dependency", endpoint.Host)
		}
		_ = internal.LogRequestError(j.serviceContext, log, "JWKS refresh failed", err)
	}
	j.cacheMu.Lock()
	defer j.cacheMu.Unlock()
	if err != nil {
		entry.err = fmt.Errorf("%w: %w", ErrJWKSFetch, err)
	} else {
		entry.stale = nil
		entry.keys = keys
		entry.expires = j.clock.Now().Add(key.interval)
	}
	close(entry.ready)
}

// A shared fetch can outlive an individual caller, but stops with the service.
func fetchJWKS(ctx context.Context, client *http.Client, uri string) (jwk.Set, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, uri, nil)
	if err != nil {
		return nil, err
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected JWKS response status %d", res.StatusCode)
	}
	return jwk.ParseReader(res.Body)
}

// fetchStatic parses the given raw JWKS document.
func (j *DefaultJWKSProvider) fetchStatic(raw string) (jwk.Set, error) {
	j.log.Debug("parsing static JWKS")

	jwks, err := jwk.Parse([]byte(raw))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrJWKSParse, err)
	}
	return jwks, nil
}
