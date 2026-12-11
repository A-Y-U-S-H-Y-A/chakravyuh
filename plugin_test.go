package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestWrapChainReRaisesAbortHandler ensures the fail-closed recover does not
// swallow http.ErrAbortHandler, which ReverseProxy uses to abort a broken
// stream (e.g. the client disconnected during a large download).
func TestWrapChainReRaisesAbortHandler(t *testing.T) {
	h := wrapChain(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic(http.ErrAbortHandler)
	}), []Plugin{passthroughPlugin{}})

	defer func() {
		if rec := recover(); rec != http.ErrAbortHandler {
			t.Fatalf("recovered %v, want http.ErrAbortHandler", rec)
		}
	}()
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
	t.Fatal("handler should have panicked")
}

// TestWrapChainFailsClosedOnPanic ensures an ordinary plugin panic still
// blocks the request instead of crashing the process.
func TestWrapChainFailsClosedOnPanic(t *testing.T) {
	h := wrapChain(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic("boom")
	}), []Plugin{passthroughPlugin{}})

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusForbidden)
	}
}
