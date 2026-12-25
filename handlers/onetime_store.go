package handlers

import (
	"errors"
	"sync"
	"time"
)

var errStoreFull = errors.New("too many entries in progress")

// onetimeStore is an in-memory, TTL-expiring store for the state of
// multi-step flows, keyed by a random token kept in a cookie. It's
// process-local: if ownscale ever runs multiple replicas behind a load
// balancer without sticky sessions, this would need to move to the database
// or a shared cache.
type onetimeStore[T any] struct {
	ttl time.Duration
	// max bounds the store's memory.
	max int

	mu    sync.Mutex
	byTok map[string]onetimeEntry[T]
}

type onetimeEntry[T any] struct {
	value     T
	createdAt time.Time
}

func newOnetimeStore[T any](ttl time.Duration, maxEntries int) *onetimeStore[T] {
	return &onetimeStore[T]{ttl: ttl, max: maxEntries, byTok: make(map[string]onetimeEntry[T])}
}

// save stores v and returns its token. Once the store is full it evicts
// expired entries, and returns errStoreFull if that frees none.
func (s *onetimeStore[T]) save(v T) (string, error) {
	tok, err := randomToken()
	if err != nil {
		return "", err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.byTok) >= s.max {
		s.evictExpiredLocked()
		if len(s.byTok) >= s.max {
			return "", errStoreFull
		}
	}
	s.byTok[tok] = onetimeEntry[T]{value: v, createdAt: time.Now()}
	return tok, nil
}

// peek returns the entry for tok without consuming it, if present and not
// expired.
func (s *onetimeStore[T]) peek(tok string) (v T, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.byTok[tok]
	if !ok || time.Since(e.createdAt) > s.ttl {
		return v, false
	}
	return e.value, true
}

// take removes and returns the entry for tok, if present and not expired.
// restore puts it back with its original expiry, for a step that failed and
// may be retried.
func (s *onetimeStore[T]) take(tok string) (v T, restore func(), ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.byTok[tok]
	delete(s.byTok, tok)
	if !ok || time.Since(e.createdAt) > s.ttl {
		return v, nil, false
	}
	return e.value, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.byTok[tok] = e
	}, true
}

// evictExpiredLocked drops stale entries left behind by abandoned flows.
// Callers must hold s.mu.
func (s *onetimeStore[T]) evictExpiredLocked() {
	for tok, e := range s.byTok {
		if time.Since(e.createdAt) > s.ttl {
			delete(s.byTok, tok)
		}
	}
}
