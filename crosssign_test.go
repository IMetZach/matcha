package matcha

import (
	"context"
	"net/http/httptest"
	"testing"

	"github.com/IMetZach/matcha/id"
)

func TestCrossSigningBootstrapAndTrust(t *testing.T) {
	hs := newE2EHS()
	hs.add("@alice:example.org", "ALICE", "alice-tok")
	hs.add("@bob:example.org", "BOB", "bob-tok")
	srv := httptest.NewServer(hs)
	defer srv.Close()

	alice := e2eClient(t, srv.URL, "@alice:example.org", "ALICE", "alice-tok")
	defer alice.Close()
	bob := e2eClient(t, srv.URL, "@bob:example.org", "BOB", "bob-tok")
	defer bob.Close()
	ctx := context.Background()

	if _, err := alice.UploadKeys(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := bob.UploadKeys(ctx); err != nil {
		t.Fatal(err)
	}
	if err := alice.BootstrapCrossSigning(ctx, "secret"); err != nil {
		t.Fatal(err)
	}
	if err := bob.BootstrapCrossSigning(ctx, "secret"); err != nil {
		t.Fatal(err)
	}

	trust, err := alice.DeviceTrust(ctx, "@alice:example.org", "ALICE")
	if err != nil {
		t.Fatal(err)
	}
	if !trust.CrossSigned {
		t.Fatalf("own device not cross-signed: %+v", trust)
	}

	if _, err := alice.QueryKeys(ctx, map[id.UserID][]id.DeviceID{"@bob:example.org": nil}); err != nil {
		t.Fatal(err)
	}
	before, err := alice.DeviceTrust(ctx, "@bob:example.org", "BOB")
	if err != nil {
		t.Fatal(err)
	}
	if before.CrossSigned {
		t.Fatal("bob should not be trusted before user signing")
	}
	if err := alice.SignUser(ctx, "@bob:example.org"); err != nil {
		t.Fatal(err)
	}
	after, err := alice.DeviceTrust(ctx, "@bob:example.org", "BOB")
	if err != nil {
		t.Fatal(err)
	}
	if !after.CrossSigned || !after.Trusted() {
		t.Fatalf("bob device trust %+v", after)
	}
	userTrust, err := alice.UserTrust(ctx, "@bob:example.org")
	if err != nil {
		t.Fatal(err)
	}
	if !userTrust.CrossSigned {
		t.Fatalf("bob user trust %+v", userTrust)
	}
}

func TestCrossSigningSecondDevice(t *testing.T) {
	hs := newE2EHS()
	hs.add("@alice:example.org", "ALICE", "alice-tok")
	hs.add("@alice:example.org", "PHONE", "phone-tok")
	srv := httptest.NewServer(hs)
	defer srv.Close()
	alice := e2eClient(t, srv.URL, "@alice:example.org", "ALICE", "alice-tok")
	defer alice.Close()
	phone := e2eClient(t, srv.URL, "@alice:example.org", "PHONE", "phone-tok")
	defer phone.Close()
	ctx := context.Background()
	if _, err := alice.UploadKeys(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := phone.UploadKeys(ctx); err != nil {
		t.Fatal(err)
	}
	if err := alice.BootstrapCrossSigning(ctx, "secret"); err != nil {
		t.Fatal(err)
	}
	before, err := alice.DeviceTrust(ctx, "@alice:example.org", "PHONE")
	if err != nil {
		t.Fatal(err)
	}
	if before.CrossSigned {
		t.Fatal("unsigned device reported cross-signed")
	}
	if err := alice.SignOwnDevice(ctx, "PHONE"); err != nil {
		t.Fatal(err)
	}
	after, err := alice.DeviceTrust(ctx, "@alice:example.org", "PHONE")
	if err != nil {
		t.Fatal(err)
	}
	if !after.CrossSigned {
		t.Fatalf("phone trust %+v", after)
	}
}
