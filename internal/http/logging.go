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

// Copyright (c) Tetrate, Inc 2024 All Rights Reserved.

package http

import (
	"context"
	"net/http"
	"time"

	"github.com/tetratelabs/telemetry"

	"github.com/istio-ecosystem/authservice/internal"
)

// LoggingRoundTripper is a http.RoundTripper that logs requests and responses.
type LoggingRoundTripper struct {
	Log      telemetry.Logger
	Delegate http.RoundTripper
}

// RoundTrip logs all the requests and responses using the configured settings.
func (l LoggingRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	log := l.Log.Context(req.Context())
	fields := []any{"method", req.Method, "dependency", req.URL.Host}
	log.Debug("HTTP request", fields...)
	start := time.Now()
	res, err := l.Delegate.RoundTrip(req)
	fields = append(fields, "duration_ms", float64(time.Since(start))/float64(time.Millisecond))
	if err != nil {
		err = internal.LogRequestError(requestContext(req), log, "HTTP request failed", err, fields...)
	} else {
		log.Debug("HTTP response", append(fields, "status", res.StatusCode)...)
	}

	return res, err
}

// requestContext returns a context that is done if the request was aborted by its caller.
//
// When http.Client.Timeout is set and the transport is not a known one (such as this round tripper),
// the client aborts the request by closing Request.Cancel. Its context deadline is enforced by a separate
// timer, so the request context may not be done yet when the error is returned. In that case the client
// also replaces the error with a plain timeout error, which drops any "already logged" marker. The caller then
// logs the failure again. Treat a closed Request.Cancel as a canceled context so it is logged only once.
func requestContext(req *http.Request) context.Context {
	ctx := req.Context()
	if ctx.Err() != nil {
		return ctx
	}
	select {
	case <-req.Cancel: //nolint: staticcheck // set by http.Client to enforce Client.Timeout
		canceled, cancel := context.WithCancel(ctx)
		cancel()
		return canceled
	default:
		return ctx
	}
}
