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
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"

	oidcv1 "github.com/istio-ecosystem/authservice/config/gen/go/v1/oidc"
	inthttp "github.com/istio-ecosystem/authservice/internal/http"
)

// nolint: lll
var (
	keys = `
{
  "keys": [
    {
      "kty": "RSA",
      "alg": "RS256",
      "use": "sig",
      "kid": "62a93512c9ee4c7f8067b5a216dade2763d32a47",
      "n":
      "up97uqrF9MWOPaPkwSaBeuAPLOr9FKcaWGdVEGzQ4f3Zq5WKVZowx9TCBxmImNJ1qmUi13pB8otwM_l5lfY1AFBMxVbQCUXntLovhDaiSvYp4wGDjFzQiYA-pUq8h6MUZBnhleYrkU7XlCBwNVyN8qNMkpLA7KFZYz-486GnV2NIJJx_4BGa3HdKwQGxi2tjuQsQvao5W4xmSVaaEWopBwMy2QmlhSFQuPUpTaywTqUcUq_6SfAHhZ4IDa_FxEd2c2z8gFGtfst9cY3lRYf-c_ZdboY3mqN9Su3-j3z5r2SHWlhB_LNAjyWlBGsvbGPlTqDziYQwZN4aGsqVKQb9Vw",
      "e": "AQAB"
    },
    {
      "kty": "RSA",
      "alg": "RS256",
      "use": "sig",
      "kid": "b3319a147514df7ee5e4bcdee51350cc890cc89e",
      "n":
      "up97uqrF9MWOPaPkwSaBeuAPLOr9FKcaWGdVEGzQ4f3Zq5WKVZowx9TCBxmImNJ1qmUi13pB8otwM_l5lfY1AFBMxVbQCUXntLovhDaiSvYp4wGDjFzQiYA-pUq8h6MUZBnhleYrkU7XlCBwNVyN8qNMkpLA7KFZYz-486GnV2NIJJx_4BGa3HdKwQGxi2tjuQsQvao5W4xmSVaaEWopBwMy2QmlhSFQuPUpTaywTqUcUq_6SfAHhZ4IDa_FxEd2c2z8gFGtfst9cY3lRYf-c_ZdboY3mqN9Su3-j3z5r2SHWlhB_LNAjyWlBGsvbGPlTqDziYQwZN4aGsqVKQb9Vw",
      "e": "AQAB"
    }
  ]
}
`

	singleKey = `
{
  "kty": "RSA",
  "alg": "RS256",
  "use": "sig",
  "kid": "62a93512c9ee4c7f8067b5a216dade2763d32a47",
  "n":
  "up97uqrF9MWOPaPkwSaBeuAPLOr9FKcaWGdVEGzQ4f3Zq5WKVZowx9TCBxmImNJ1qmUi13pB8otwM_l5lfY1AFBMxVbQCUXntLovhDaiSvYp4wGDjFzQiYA-pUq8h6MUZBnhleYrkU7XlCBwNVyN8qNMkpLA7KFZYz-486GnV2NIJJx_4BGa3HdKwQGxi2tjuQsQvao5W4xmSVaaEWopBwMy2QmlhSFQuPUpTaywTqUcUq_6SfAHhZ4IDa_FxEd2c2z8gFGtfst9cY3lRYf-c_ZdboY3mqN9Su3-j3z5r2SHWlhB_LNAjyWlBGsvbGPlTqDziYQwZN4aGsqVKQb9Vw",
  "e": "AQAB"
}
`
)

func TestStaticJWKSProvider(t *testing.T) {
	tlsPool := inthttp.NewTLSConfigPool(noopWatcher{})

	t.Run("invalid", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cache := NewJWKSProvider(tlsPool)
		go func() { require.NoError(t, cache.ServeContext(ctx)) }()
		t.Cleanup(cancel)

		_, err := cache.Get(t.Context(), &oidcv1.OIDCConfig{
			JwksConfig: &oidcv1.OIDCConfig_Jwks{
				Jwks: "{aaa}",
			},
		})

		require.ErrorIs(t, err, ErrJWKSParse)
	})

	t.Run("single-key", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cache := NewJWKSProvider(tlsPool)
		go func() { require.NoError(t, cache.ServeContext(ctx)) }()
		t.Cleanup(cancel)

		jwks, err := cache.Get(t.Context(), &oidcv1.OIDCConfig{
			JwksConfig: &oidcv1.OIDCConfig_Jwks{
				Jwks: singleKey,
			},
		})

		require.NoError(t, err)
		require.Equal(t, 1, jwks.Len())

		key, ok := jwks.LookupKeyID("62a93512c9ee4c7f8067b5a216dade2763d32a47")
		require.True(t, ok)
		require.Equal(t, jwa.RS256, key.Algorithm())
		require.Equal(t, jwa.KeyType("RSA"), key.KeyType())
		require.Equal(t, "62a93512c9ee4c7f8067b5a216dade2763d32a47", key.KeyID())
	})

	t.Run("multiple-keys", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cache := NewJWKSProvider(tlsPool)
		go func() { require.NoError(t, cache.ServeContext(ctx)) }()
		t.Cleanup(cancel)

		jwks, err := cache.Get(t.Context(), &oidcv1.OIDCConfig{
			JwksConfig: &oidcv1.OIDCConfig_Jwks{
				Jwks: keys,
			},
		})

		require.NoError(t, err)
		require.Equal(t, 2, jwks.Len())

		key, ok := jwks.LookupKeyID("62a93512c9ee4c7f8067b5a216dade2763d32a47")
		require.True(t, ok)
		require.Equal(t, jwa.RS256, key.Algorithm())
		require.Equal(t, jwa.KeyType("RSA"), key.KeyType())
		require.Equal(t, "62a93512c9ee4c7f8067b5a216dade2763d32a47", key.KeyID())

		key, ok = jwks.LookupKeyID("b3319a147514df7ee5e4bcdee51350cc890cc89e")
		require.True(t, ok)
		require.Equal(t, jwa.RS256, key.Algorithm())
		require.Equal(t, jwa.KeyType("RSA"), key.KeyType())
		require.Equal(t, "b3319a147514df7ee5e4bcdee51350cc890cc89e", key.KeyID())
	})
}

func TestDynamicJWKSProvider(t *testing.T) {
	var (
		pub  = newKey(t)
		jwks = newKeySet(t, pub)

		tlsPool  = inthttp.NewTLSConfigPool(noopWatcher{})
		newCache = func(t *testing.T) *DefaultJWKSProvider {
			cache := NewJWKSProvider(tlsPool)
			go func() { _ = cache.ServeContext(t.Context()) }()
			return cache
		}
	)

	t.Run("failed initial fetch is retried on the next lookup", func(t *testing.T) {
		server := newTestServer(t, jwks)
		config := &oidcv1.OIDCConfig{
			JwksConfig: &oidcv1.OIDCConfig_JwksFetcher{
				JwksFetcher: &oidcv1.OIDCConfig_JwksFetcherConfig{
					JwksUri: server.URL + "/not-found",
				},
			},
		}
		cache := newCache(t)

		for i := int32(1); i <= 2; i++ {
			_, err := cache.Get(t.Context(), config)
			require.ErrorIs(t, err, ErrJWKSFetch)
			require.Equal(t, i, atomic.LoadInt32(server.requestCount))
		}
	})

	t.Run("canceling a caller leaves the shared fetch running", func(t *testing.T) {
		started := make(chan struct{})
		release := make(chan struct{})
		var calls atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if calls.Add(1) == 1 {
				close(started)
			}
			<-release
			_ = json.NewEncoder(w).Encode(jwks)
		}))
		defer server.Close()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		cache := newCache(t)
		config := &oidcv1.OIDCConfig{JwksConfig: &oidcv1.OIDCConfig_JwksFetcher{
			JwksFetcher: &oidcv1.OIDCConfig_JwksFetcherConfig{JwksUri: server.URL},
		}}
		done := make(chan error, 1)
		go func() { _, err := cache.Get(ctx, config); done <- err }()
		select {
		case <-started:
			cancel()
		case <-time.After(5 * time.Second):
			close(release)
			t.Fatal("JWKS fetch did not start")
		}
		err := <-done
		close(release)
		require.ErrorIs(t, err, context.Canceled)
		keys, err := cache.Get(t.Context(), config)
		require.NoError(t, err)
		require.Equal(t, jwks, keys)
		require.Equal(t, int32(1), calls.Load())
	})

	t.Run("cache load", func(t *testing.T) {
		server := newTestServer(t, jwks)
		config := &oidcv1.OIDCConfig{
			JwksConfig: &oidcv1.OIDCConfig_JwksFetcher{
				JwksFetcher: &oidcv1.OIDCConfig_JwksFetcherConfig{
					JwksUri:                  server.URL,
					PeriodicFetchIntervalSec: 1,
				},
			},
			SkipVerifyPeerCert: structpb.NewBoolValue(true),
		}
		cache := newCache(t)

		keys, err := cache.Get(t.Context(), config)
		require.NoError(t, err)
		require.Equal(t, jwks, keys)
		require.Equal(t, int32(1), atomic.LoadInt32(server.requestCount))
	})

	t.Run("cached results", func(t *testing.T) {
		server := newTestServer(t, jwks)
		config := &oidcv1.OIDCConfig{
			JwksConfig: &oidcv1.OIDCConfig_JwksFetcher{
				JwksFetcher: &oidcv1.OIDCConfig_JwksFetcherConfig{
					JwksUri:                  server.URL,
					PeriodicFetchIntervalSec: 60,
				},
			},
		}
		cache := newCache(t)

		for i := 0; i < 5; i++ {
			keys, err := cache.Get(t.Context(), config)
			require.NoError(t, err)
			require.Equal(t, jwks, keys)
			require.Equal(t, int32(1), atomic.LoadInt32(server.requestCount)) // Cached results after the first request
		}
	})

	t.Run("failed refresh does not extend the stale window", func(t *testing.T) {
		var calls atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			switch calls.Add(1) {
			case 1:
				_ = json.NewEncoder(w).Encode(jwks)
				return
			case 2, 3:
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			_, _ = w.Write([]byte(`{"keys":[]}`))
		}))
		defer server.Close()
		config := &oidcv1.OIDCConfig{JwksConfig: &oidcv1.OIDCConfig_JwksFetcher{
			JwksFetcher: &oidcv1.OIDCConfig_JwksFetcherConfig{JwksUri: server.URL},
		}}
		var now time.Time
		cache := newCache(t)
		cache.clock.NowFn = func() time.Time { return now }
		for _, tc := range []struct {
			elapsed  time.Duration
			requests int32
			keys     int
		}{
			{0, 1, 1},
			{19 * time.Minute, 1, 1},
			{25 * time.Minute, 2, 1},
			{39 * time.Minute, 2, 1},
		} {
			now = time.Unix(0, 0).Add(tc.elapsed)
			keys, err := cache.Get(t.Context(), config)
			require.NoError(t, err)
			// Wait for the asynchronous attempt before advancing the clock.
			for _, entry := range cache.cache {
				<-entry.ready
			}
			require.Equal(t, tc.requests, calls.Load(), tc.elapsed)
			require.Equal(t, tc.keys, keys.Len(), tc.elapsed)
		}
		now = time.Unix(0, 0).Add(40 * time.Minute)
		_, err := cache.Get(t.Context(), config)
		require.ErrorIs(t, err, ErrJWKSFetch)
		require.Equal(t, int32(3), calls.Load())
		keys, err := cache.Get(t.Context(), config)
		require.NoError(t, err)
		require.Zero(t, keys.Len())
		require.Equal(t, int32(4), calls.Load())
	})

	t.Run("shared refresh serves stale keys only until the bound", func(t *testing.T) {
		var calls atomic.Int32
		started := make(chan struct{})
		blocked, release := context.WithCancel(t.Context())
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			switch calls.Add(1) {
			case 1:
				_ = json.NewEncoder(w).Encode(jwks)
				return
			case 2:
				close(started)
				<-blocked.Done()
			}
			_, _ = w.Write([]byte(`{"keys":[]}`))
		}))
		defer server.Close()
		defer release()
		config := &oidcv1.OIDCConfig{JwksConfig: &oidcv1.OIDCConfig_JwksFetcher{
			JwksFetcher: &oidcv1.OIDCConfig_JwksFetcherConfig{JwksUri: server.URL},
		}}
		cache := newCache(t)
		var elapsed atomic.Int64
		cache.clock.NowFn = func() time.Time { return time.Unix(0, elapsed.Load()) }
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		initial, err := cache.Get(ctx, config)
		require.NoError(t, err)
		elapsed.Store(int64(DefaultFetchInterval))
		stale, err := cache.Get(ctx, config)
		require.NoError(t, err)
		require.Same(t, initial, stale)
		select {
		case <-started:
		case <-ctx.Done():
			t.Fatal("refresh did not start")
		}
		elapsed.Store(int64(2*DefaultFetchInterval - time.Nanosecond))
		stale, err = cache.Get(ctx, config)
		require.NoError(t, err)
		require.Same(t, initial, stale)
		elapsed.Store(int64(2 * DefaultFetchInterval))
		// At the bound, lookup must select the still-pending fetch, not the old keys.
		for key, pending := range cache.cache {
			entry, lookupErr := cache.lookup(key, config)
			require.NoError(t, lookupErr)
			require.Same(t, pending, entry)
		}
		release()
		fresh, err := cache.Get(ctx, config)
		require.NoError(t, err)
		require.Zero(t, fresh.Len())
		require.Equal(t, int32(2), calls.Load())
	})

	t.Run("cache refresh after long idle", func(t *testing.T) {
		server := newTestServer(t, jwks)
		config := &oidcv1.OIDCConfig{
			JwksConfig: &oidcv1.OIDCConfig_JwksFetcher{
				JwksFetcher: &oidcv1.OIDCConfig_JwksFetcherConfig{
					JwksUri:                  server.URL,
					PeriodicFetchIntervalSec: 1,
				},
			},
		}
		cache := newCache(t)
		now := time.Unix(0, 0)
		cache.clock.NowFn = func() time.Time { return now }

		keys, err := cache.Get(t.Context(), config)
		require.NoError(t, err)
		require.Equal(t, 1, keys.Len())
		require.NoError(t, jwks.RemoveKey(pub))

		// Expiration alone must not trigger an HTTP request.
		now = now.Add(3 * time.Second)
		require.Equal(t, int32(1), atomic.LoadInt32(server.requestCount))

		results := make(chan error, 10)
		for range cap(results) {
			go func() {
				keys, err := cache.Get(t.Context(), config)
				if err == nil && keys.Len() != 0 {
					err = errors.New("expected refreshed JWKS")
				}
				results <- err
			}()
		}
		for range cap(results) {
			require.NoError(t, <-results)
		}
		require.Equal(t, int32(2), atomic.LoadInt32(server.requestCount))
	})
}

type server struct {
	*httptest.Server
	requestCount *int32
}

func newTestServer(t *testing.T, jwks jwk.Set) *server {
	s := &server{requestCount: new(int32)}
	s.Server = httptest.NewServer(http.HandlerFunc(func(res http.ResponseWriter, req *http.Request) {
		atomic.AddInt32(s.requestCount, 1)

		if strings.HasSuffix(req.URL.Path, "/not-found") {
			res.WriteHeader(404)
			return
		}

		bytes, err := json.Marshal(jwks)
		require.NoError(t, err)
		res.WriteHeader(200)
		_, _ = res.Write(bytes)
	}))
	t.Cleanup(func() { atomic.StoreInt32(s.requestCount, 0) })
	t.Cleanup(s.Close)
	return s
}

const keyID = "test"

func newKeySet(t *testing.T, keys ...jwk.Key) jwk.Set {
	jwks := jwk.NewSet()
	for _, k := range keys {
		require.NoError(t, jwks.AddKey(k))
	}
	return jwks
}

func newKey(t *testing.T) jwk.Key {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	pub, err := jwk.FromRaw(rsaKey.PublicKey)
	require.NoError(t, err)

	err = pub.Set(jwk.KeyIDKey, keyID)
	require.NoError(t, err)
	err = pub.Set(jwk.AlgorithmKey, jwa.RS256)
	require.NoError(t, err)

	return pub
}

func TestJWKSFetchStopsWithService(t *testing.T) {
	started := make(chan struct{})
	stopped := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, req *http.Request) {
		close(started)
		<-req.Context().Done()
		close(stopped)
	}))
	defer server.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	provider := NewJWKSProvider(inthttp.NewTLSConfigPool(noopWatcher{}))
	serviceDone := make(chan error, 1)
	go func() { serviceDone <- provider.ServeContext(ctx) }()
	cfg := &oidcv1.OIDCConfig{JwksConfig: &oidcv1.OIDCConfig_JwksFetcher{
		JwksFetcher: &oidcv1.OIDCConfig_JwksFetcherConfig{JwksUri: server.URL},
	}}
	done := make(chan error, 1)
	go func() { _, err := provider.Get(t.Context(), cfg); done <- err }()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("JWKS fetch did not start")
	}
	cancel()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("JWKS request ignored service shutdown")
	}
	select {
	case err := <-done:
		require.Error(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("JWKS lookup did not stop")
	}
	require.NoError(t, <-serviceDone)
}

func TestJWKSCacheRespectsRequestTimeout(t *testing.T) {
	server := newTestServer(t, newKeySet(t, newKey(t)))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	provider := NewJWKSProvider(inthttp.NewTLSConfigPool(noopWatcher{}))
	go func() { _ = provider.ServeContext(ctx) }()

	cfg := &oidcv1.OIDCConfig{JwksConfig: &oidcv1.OIDCConfig_JwksFetcher{
		JwksFetcher: &oidcv1.OIDCConfig_JwksFetcherConfig{JwksUri: server.URL},
	}}
	shorter := proto.CloneOf(cfg)
	shorter.IdpRequestTimeoutSec = proto.Uint32(1)
	for _, config := range []*oidcv1.OIDCConfig{cfg, shorter, cfg, shorter} {
		_, err := provider.Get(ctx, config)
		require.NoError(t, err)
	}
	require.Equal(t, int32(2), atomic.LoadInt32(server.requestCount))
}

func TestJWKSWaitForStartupCancels(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	provider := NewJWKSProvider(nil)
	_, err := provider.Get(ctx, &oidcv1.OIDCConfig{JwksConfig: &oidcv1.OIDCConfig_JwksFetcher{
		JwksFetcher: &oidcv1.OIDCConfig_JwksFetcherConfig{JwksUri: "https://example.com/jwks"},
	}})
	require.ErrorIs(t, err, context.Canceled)
}
