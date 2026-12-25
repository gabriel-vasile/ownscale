package handlers

import (
	"errors"
	"strconv"
	"testing"
	"time"
)

func TestOnetimeStoreTake(t *testing.T) {
	s := newOnetimeStore[string](time.Minute, 10)
	tok, err := s.save("a")
	if err != nil {
		t.Fatalf("save: %v", err)
	}
	if got, ok := s.peek(tok); !ok || got != "a" {
		t.Fatalf("peek = %q, %v, want a, true", got, ok)
	}
	got, restore, ok := s.take(tok)
	if !ok || got != "a" {
		t.Fatalf("take = %q, %v, want a, true", got, ok)
	}
	if _, _, ok := s.take(tok); ok {
		t.Error("take again: want ok=false, entries are single-use")
	}
	restore()
	if _, _, ok := s.take(tok); !ok {
		t.Error("take after restore: want ok=true")
	}
}

func TestOnetimeStoreMissing(t *testing.T) {
	s := newOnetimeStore[string](time.Minute, 10)
	s.byTok["expired"] = onetimeEntry[string]{value: "a", createdAt: time.Now().Add(-2 * time.Minute)}
	for _, tok := range []string{"unknown", "expired"} {
		t.Run(tok, func(t *testing.T) {
			if _, ok := s.peek(tok); ok {
				t.Error("peek: want ok=false")
			}
			if _, _, ok := s.take(tok); ok {
				t.Error("take: want ok=false")
			}
		})
	}
}

// TestOnetimeStoreFull verifies a full store makes room by dropping expired
// entries, and refuses new ones otherwise.
func TestOnetimeStoreFull(t *testing.T) {
	const maxEntries = 10
	tests := []struct {
		name    string
		age     time.Duration
		wantErr error
	}{
		{"all live", 0, errStoreFull},
		{"all expired", 2 * time.Minute, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newOnetimeStore[string](time.Minute, maxEntries)
			for i := range maxEntries {
				s.byTok[strconv.Itoa(i)] = onetimeEntry[string]{createdAt: time.Now().Add(-tt.age)}
			}
			if _, err := s.save(""); !errors.Is(err, tt.wantErr) {
				t.Fatalf("save: err = %v, want %v", err, tt.wantErr)
			}
			if len(s.byTok) > maxEntries {
				t.Errorf("store holds %d entries, want at most %d", len(s.byTok), maxEntries)
			}
		})
	}
}
