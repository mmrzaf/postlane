package password

import (
	"testing"
	"testing/synctest"
	"time"
)

func TestPasswordHasher(t *testing.T) {
	params := DefaultPasswordParams()
	// Keep unit tests inexpensive while still exercising the exact format and code path.
	params.MemoryKiB = 64 * 1024
	params.Iterations = 1

	hasher, err := NewPasswordHasher(params)
	if err != nil {
		t.Fatalf("NewPasswordHasher() error = %v", err)
	}

	encoded, err := hasher.Hash("correct horse battery staple")
	if err != nil {
		t.Fatalf("Hash() error = %v", err)
	}
	if encoded == "correct horse battery staple" {
		t.Fatal("password was not hashed")
	}

	ok, err := hasher.Compare("correct horse battery staple", encoded)
	if err != nil {
		t.Fatalf("Compare() error = %v", err)
	}
	if !ok {
		t.Fatal("correct password did not verify")
	}

	ok, err = hasher.Compare("wrong password", encoded)
	if err != nil {
		t.Fatalf("Compare(wrong) error = %v", err)
	}
	if ok {
		t.Fatal("wrong password verified")
	}

	if hasher.NeedsRehash(encoded) {
		t.Fatal("fresh hash unexpectedly needs rehash")
	}
}

func TestPasswordHasherRejectsMalformedHash(t *testing.T) {
	params := DefaultPasswordParams()
	hasher, err := NewPasswordHasher(params)
	if err != nil {
		t.Fatalf("NewPasswordHasher() error = %v", err)
	}

	for _, bad := range []string{
		"",
		"plaintext",
		"$argon2i$v=19$m=65536,t=3,p=4$c2FsdA$a2V5",
		"$argon2id$v=19$m=999999999,t=3,p=4$c2FsdA$a2V5",
	} {
		if _, err := hasher.Compare("password", bad); err == nil {
			t.Fatalf("Compare(%q) expected error", bad)
		}
	}
}

func TestPasswordHasherWaitsBrieflyForCapacity(t *testing.T) {
	params := DefaultPasswordParams()
	params.MaxConcurrent = 1
	hasher, err := NewPasswordHasher(params)
	if err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		hasher.sem = make(chan struct{}, 1)
		hasher.sem <- struct{}{}
		if _, err := hasher.Hash("correct horse battery staple"); err != ErrPasswordBusy {
			t.Fatalf("Hash() error = %v, want %v", err, ErrPasswordBusy)
		}
		go func() {
			time.Sleep(acquireTimeout / 2)
			<-hasher.sem
		}()
		if _, err := hasher.Hash("correct horse battery staple"); err != nil {
			t.Fatalf("a slot was freed in time: %v", err)
		}
	})
}
